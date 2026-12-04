#!/usr/bin/env python3
"""Owner-authenticated mTLS control plane for an FRR-managed KING gateway.

The agent is intentionally opt-in and loopback-bound by default. Remote binds
require an explicit flag, a trusted client CA, and SHA-256 client-certificate
fingerprints. No endpoint accepts shell commands or arbitrary filesystem paths.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import king_frr_config as frr

MAX_BODY_BYTES = 1_048_576
CLOCK_SKEW_SECONDS = 300
NONCE_TTL_SECONDS = 600
MAX_NONCES = 4096


def normalize_fingerprint(value: str) -> str:
    normalized = value.replace(":", "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", normalized):
        raise ValueError("client certificate fingerprint must be 32-byte SHA-256 hex")
    return normalized


def parse_fingerprints(value: str) -> frozenset[str]:
    items = [item.strip() for item in value.split(",") if item.strip()]
    if not items:
        raise ValueError("at least one owner client certificate fingerprint is required")
    return frozenset(normalize_fingerprint(item) for item in items)


def config_digest(document: dict[str, Any]) -> str:
    encoded = json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class NonceGuard:
    """Bounded replay guard for state-changing requests over authenticated TLS."""
    def __init__(self, ttl_seconds: int = NONCE_TTL_SECONDS, max_entries: int = MAX_NONCES):
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._seen: OrderedDict[str, float] = OrderedDict()
        self._lock = threading.Lock()

    def accept(self, timestamp: str, nonce: str, now: float | None = None) -> bool:
        current = time.time() if now is None else now
        try:
            issued = int(timestamp)
        except (TypeError, ValueError):
            return False
        if abs(current - issued) > CLOCK_SKEW_SECONDS:
            return False
        if not isinstance(nonce, str) or not re.fullmatch(r"[A-Za-z0-9_-]{20,128}", nonce):
            return False
        with self._lock:
            expired = [key for key, seen_at in self._seen.items() if current - seen_at > self.ttl_seconds]
            for key in expired:
                self._seen.pop(key, None)
            if nonce in self._seen or len(self._seen) >= self.max_entries:
                # Never evict a still-live nonce: doing so would make a replay
                # valid again before its timestamp window expires.
                return False
            self._seen[nonce] = current
        return True


def _run(command: list[str], timeout: int = 8) -> dict[str, Any]:
    binary = shutil.which(command[0])
    if binary is None:
        return {"available": False, "returncode": None, "output": f"{command[0]} not found"}
    try:
        result = subprocess.run(
            [binary, *command[1:]], check=False, capture_output=True, text=True,
            timeout=timeout, env={"PATH": os.environ.get("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"), "LANG": "C"},
        )
        output = (result.stdout + result.stderr).strip()
        return {"available": True, "returncode": result.returncode, "output": output[-16000:]}
    except subprocess.TimeoutExpired:
        return {"available": True, "returncode": None, "output": f"command timed out after {timeout}s"}
    except OSError as exc:
        return {"available": True, "returncode": None, "output": str(exc)}


def _state_records(result: dict[str, Any], fields: tuple[str, ...]) -> list[str]:
    """Extract state labels from version-tolerant FRR JSON responses."""
    if not result.get("available") or result.get("returncode") != 0:
        return []
    try:
        payload = json.loads(result.get("output", ""))
    except (TypeError, json.JSONDecodeError):
        return []

    found: list[str] = []
    def visit(value: Any) -> None:
        if isinstance(value, dict):
            for field in fields:
                candidate = value.get(field)
                if isinstance(candidate, str):
                    found.append(candidate.strip().lower())
                    break
            for child in value.values():
                visit(child)
        elif isinstance(value, list):
            for child in value:
                visit(child)
    visit(payload)
    return found


def _peer_state_records(
    result: dict[str, Any],
    state_fields: tuple[str, ...],
) -> list[tuple[str, str]]:
    """Extract (normalized peer IP, state) pairs from FRR's nested JSON views."""
    if not result.get("available") or result.get("returncode") != 0:
        return []
    try:
        payload = json.loads(result.get("output", ""))
    except (TypeError, json.JSONDecodeError):
        return []

    records: list[tuple[str, str]] = []
    peer_fields = ("peer", "peerAddress", "peer_address", "neighborAddress",
                   "neighbor_address", "nbrAddress", "address", "remoteAddress")
    def normalize_peer(value: Any) -> str | None:
        if not isinstance(value, str):
            return None
        try:
            return str(ipaddress.ip_address(value.strip().strip("[]")))
        except ValueError:
            return None

    def visit(value: Any, inherited_peer: str | None = None) -> None:
        if isinstance(value, dict):
            peer = next((normalize_peer(value.get(field)) for field in peer_fields
                         if normalize_peer(value.get(field)) is not None), None)
            peer = peer or inherited_peer
            for field in state_fields:
                state = value.get(field)
                if isinstance(state, str):
                    if peer:
                        records.append((peer, state.strip().lower()))
                    break
            for key, child in value.items():
                child_peer = normalize_peer(key) or peer
                visit(child, child_peer)
        elif isinstance(value, list):
            for child in value:
                visit(child, inherited_peer)
    visit(payload)
    return records


def _read_interface_counters(interface: str) -> tuple[int, int]:
    """Read Linux interface byte counters without invoking a shell."""
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface):
        raise ValueError("invalid tunnel interface name")
    root = Path("/sys/class/net") / interface / "statistics"
    return int((root / "tx_bytes").read_text().strip()), int((root / "rx_bytes").read_text().strip())


def _probe_tunnel_traffic(interface: str | None, target: str | None) -> dict[str, Any]:
    """Run an owner-configured ICMP probe bound to a tunnel interface and correlate byte deltas."""
    if not interface or not target:
        return {"verified": False, "reason": "tunnel probe is not configured"}
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface):
        return {"verified": False, "reason": "invalid tunnel interface name"}
    try:
        address = ipaddress.ip_address(target)
    except ValueError:
        return {"verified": False, "reason": "probe target must be an IP address"}
    if address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local:
        return {"verified": False, "reason": "probe target must be a non-local unicast address"}
    ping = shutil.which("ping")
    if not ping:
        return {"verified": False, "reason": "ping utility is unavailable"}
    try:
        before_tx, before_rx = _read_interface_counters(interface)
        result = subprocess.run(
            [ping, "-n", "-I", interface, "-c", "3", "-W", "2", str(address)],
            capture_output=True, text=True, timeout=9, check=False,
        )
        after_tx, after_rx = _read_interface_counters(interface)
    except (OSError, ValueError, subprocess.TimeoutExpired) as exc:
        return {"verified": False, "reason": type(exc).__name__}
    packet_summary = re.search(
        r"(\d+)\s+packets transmitted,\s*(\d+)\s+(?:packets )?received",
        result.stdout or "",
        re.IGNORECASE,
    )
    packets_transmitted = int(packet_summary.group(1)) if packet_summary else 0
    packets_received = int(packet_summary.group(2)) if packet_summary else 0
    probe_packets_verified = (
        result.returncode == 0
        and packets_transmitted > 0
        and packets_received == packets_transmitted
    )
    tx_delta = max(0, after_tx - before_tx)
    rx_delta = max(0, after_rx - before_rx)
    return {
        "verified": probe_packets_verified and tx_delta > 0 and rx_delta > 0,
        "interface": interface,
        "target": str(address),
        "probe_success": probe_packets_verified,
        "tx_bytes_delta": tx_delta,
        "rx_bytes_delta": rx_delta,
        "reason": "probe succeeded with complete replies and bidirectional interface byte deltas"
            if probe_packets_verified and tx_delta > 0 and rx_delta > 0
            else "probe packet-loss or bidirectional interface byte-delta check failed",
    }


def _runtime_adjacency_evidence(
    status: dict[str, Any], traffic_probe: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Report live routing adjacencies independently from optional BFD correlation."""
    bfd_records = _peer_state_records(status.get("bfd_json", {}), ("status", "state"))
    bgp_records = _peer_state_records(status.get("bgp_summary_json", {}), ("state", "peerState"))
    ospf_v2_records = _peer_state_records(
        status.get("ospf_v2_json", {}), ("nbrState", "neighborState", "state")
    )
    ospf_v3_records = _peer_state_records(
        status.get("ospf_v3_json", {}), ("state", "neighborState", "nbrState")
    )
    bfd_states = _state_records(status.get("bfd_json", {}), ("status", "state"))
    bgp_states = _state_records(status.get("bgp_summary_json", {}), ("state", "peerState"))
    ospf_v2_states = _state_records(
        status.get("ospf_v2_json", {}), ("nbrState", "neighborState", "state")
    )
    ospf_v3_states = _state_records(
        status.get("ospf_v3_json", {}), ("state", "neighborState", "nbrState")
    )
    bfd_up_peers = {peer for peer, state in bfd_records if state == "up"}
    routing_up_peers = {
        peer for peer, state in bgp_records if state == "established"
    } | {
        peer for peer, state in ospf_v2_records if state in {"full", "full/dr", "full/bdr"}
    } | {
        peer for peer, state in ospf_v3_records if state in {"full", "full/dr", "full/bdr"}
    }
    bgp_up_peers = {peer for peer, state in bgp_records if state == "established"}
    ospf_v2_up_peers = {peer for peer, state in ospf_v2_records if state in {"full", "full/dr", "full/bdr"}}
    ospf_v3_up_peers = {peer for peer, state in ospf_v3_records if state in {"full", "full/dr", "full/bdr"}}
    bgp_bfd_matches = bfd_up_peers & bgp_up_peers
    ospf_v2_bfd_matches = bfd_up_peers & ospf_v2_up_peers
    ospf_v3_bfd_matches = bfd_up_peers & ospf_v3_up_peers
    matched_peers = bgp_bfd_matches | ospf_v2_bfd_matches | ospf_v3_bfd_matches
    routing_peers = bgp_up_peers | ospf_v2_up_peers | ospf_v3_up_peers
    bfd_total = len(bfd_states)
    bfd_up = sum(state == "up" for state in bfd_states)
    bgp_established = sum(state == "established" for state in bgp_states)
    ospf_v2_full = sum(state in {"full", "full/dr", "full/bdr"} for state in ospf_v2_states)
    ospf_v3_full = sum(state in {"full", "full/dr", "full/bdr"} for state in ospf_v3_states)
    routing_adjacencies = bgp_established + ospf_v2_full + ospf_v3_full
    return {
        # BFD is optional in BGP/OSPF deployments. A protocol adjacency is
        # verified from its own live FRR state; BFD correlation is reported
        # separately and never fabricated when BFD is not configured.
        "captured_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "runtime_adjacency_verified": bool(routing_peers),
        "bfd_sessions_observed": bfd_total,
        "bfd_sessions_up": bfd_up,
        "bgp_established_peers": bgp_established,
        "ospf_v2_full_neighbors": ospf_v2_full,
        "ospf_v3_full_neighbors": ospf_v3_full,
        "routing_adjacencies_observed": routing_adjacencies,
        "bfd_routing_peer_matches": len(matched_peers),
        "bgp_bfd_peer_matches": len(bgp_bfd_matches),
        "ospf_v2_bfd_peer_matches": len(ospf_v2_bfd_matches),
        "ospf_v3_bfd_peer_matches": len(ospf_v3_bfd_matches),
        "bgp_adjacency_verified": bool(bgp_up_peers),
        "ospf_v2_adjacency_verified": bool(ospf_v2_up_peers),
        "ospf_v3_adjacency_verified": bool(ospf_v3_up_peers),
        "bgp_bfd_adjacency_verified": bool(bgp_bfd_matches),
        "ospf_v2_bfd_adjacency_verified": bool(ospf_v2_bfd_matches),
        "ospf_v3_bfd_adjacency_verified": bool(ospf_v3_bfd_matches),
        "matched_peer_addresses": sorted(matched_peers),
        "routing_peer_addresses": sorted(routing_peers),
        "bgp_matched_peer_addresses": sorted(bgp_bfd_matches),
        "ospf_v2_matched_peer_addresses": sorted(ospf_v2_bfd_matches),
        "ospf_v3_matched_peer_addresses": sorted(ospf_v3_bfd_matches),
        "evidence_sources": [
            "show bfd peers json", "show bgp summary json",
            "show ip ospf neighbor json", "show ipv6 ospf6 neighbor json",
        ],
        "tunnel_traffic_verified": bool(traffic_probe and traffic_probe.get("verified") is True),
        "tunnel_traffic_probe": traffic_probe or {"verified": False, "reason": "not configured"},
    }


def collect_frr_status(
    traffic_interface: str | None = None, traffic_probe_target: str | None = None,
) -> dict[str, Any]:
    """Collect read-only daemon, BGP, OSPFv2/v3, BFD and RIB evidence."""
    commands = {
        "service": ["systemctl", "is-active", "frr"],
        "bgp": ["vtysh", "-c", "show bgp summary"],
        "bgp_summary_json": ["vtysh", "-c", "show bgp summary json"],
        "ospf_v2_json": ["vtysh", "-c", "show ip ospf neighbor json"],
        "ospf_v3_json": ["vtysh", "-c", "show ipv6 ospf6 neighbor json"],
        "bgp_neighbors": ["vtysh", "-c", "show bgp neighbors established"],
        "bgp_ipv4_routes": ["vtysh", "-c", "show ip route bgp"],
        "bgp_ipv6_routes": ["vtysh", "-c", "show ipv6 route bgp"],
        "ospf_v2": ["vtysh", "-c", "show ip ospf neighbor"],
        "ospf_v2_interfaces": ["vtysh", "-c", "show ip ospf interface"],
        "ospf_v3": ["vtysh", "-c", "show ipv6 ospf6 neighbor"],
        "ospf_v3_interfaces": ["vtysh", "-c", "show ipv6 ospf6 interface"],
        "bfd": ["vtysh", "-c", "show bfd peers"],
        "bfd_json": ["vtysh", "-c", "show bfd peers json"],
        "bfd_brief": ["vtysh", "-c", "show bfd peers brief json"],
        "bfd_counters": ["vtysh", "-c", "show bfd peers counters"],
        "bfd_counters_json": ["vtysh", "-c", "show bfd peers counters json"],
        "bfd_static_routes": ["vtysh", "-c", "show bfd static route json"],
        "bfd_distributed": ["vtysh", "-c", "show bfd distributed"],
        "ipv4_rib": ["vtysh", "-c", "show ip route"],
        "ipv6_rib": ["vtysh", "-c", "show ipv6 route"],
    }
    # Query independent FRR views concurrently so a large BGP/OSPF/BFD
    # status snapshot does not serialize dozens of vtysh process startups.
    with ThreadPoolExecutor(max_workers=8) as executor:
        pending = {
            name: executor.submit(_run, command, timeout=5)
            for name, command in commands.items()
        }
        snapshot = {name: future.result() for name, future in pending.items()}
        traffic_probe = _probe_tunnel_traffic(traffic_interface, traffic_probe_target)
        snapshot["runtime_evidence"] = _runtime_adjacency_evidence(snapshot, traffic_probe)
        return snapshot


class AgentState:
    def __init__(
        self, fingerprints: frozenset[str], config_path: Path, backup_dir: Path, audit_path: Path,
        traffic_interface: str | None = None, traffic_probe_target: str | None = None,
    ):
        self.fingerprints = fingerprints
        self.config_path = config_path
        self.backup_dir = backup_dir
        self.audit_path = audit_path
        self.traffic_interface = traffic_interface
        self.traffic_probe_target = traffic_probe_target
        self.nonces = NonceGuard()
        # Random per-process identity; a client pins it for its full control transaction.
        self.instance_id = secrets.token_urlsafe(32)
        self.lock = threading.RLock()

    def audit(self, action: str, fingerprint: str, digest: str | None, outcome: str, detail: str = "") -> None:
        record = {
            "at": datetime.now(timezone.utc).isoformat(),
            "actor_certificate_sha256": fingerprint,
            "action": action,
            "config_sha256": digest,
            "outcome": outcome,
            "detail": detail[:500],
        }
        payload = (json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        self.audit_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.audit_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)


def make_handler(state: AgentState):
    class Handler(BaseHTTPRequestHandler):
        server_version = "KING-Gateway-Agent/1"
        sys_version = ""

        def setup(self) -> None:
            # Bound slow/incomplete request headers and bodies so worker threads
            # cannot be pinned indefinitely by an authenticated client.
            self.connection.settimeout(30)
            super().setup()

        def log_message(self, fmt: str, *args: Any) -> None:
            # Avoid leaking request bodies, credentials, or topology to stderr.
            sys.stderr.write("KING-GATEWAY-HTTP " + (fmt % args) + "\n")

        def _identity(self) -> str | None:
            certificate = self.connection.getpeercert(binary_form=True)
            if not certificate:
                return None
            fingerprint = hashlib.sha256(certificate).hexdigest()
            return fingerprint if any(hmac.compare_digest(fingerprint, allowed) for allowed in state.fingerprints) else None

        def _send(self, status: int, payload: dict[str, Any]) -> None:
            request_nonce = self.headers.get("X-King-Request-Nonce", "")
            if re.fullmatch(r"[A-Za-z0-9_-]{43}", request_nonce):
                payload = {**payload, "request_nonce": request_nonce}
                frr_status = payload.get("frr")
                if isinstance(frr_status, dict):
                    runtime = frr_status.get("runtime_evidence")
                    if isinstance(runtime, dict):
                        frr_status = dict(frr_status)
                        runtime = {**runtime, "request_nonce": request_nonce,
                                   "gateway_instance_id": state.instance_id}
                        frr_status["runtime_evidence"] = runtime
                        payload = {**payload, "frr": frr_status}
            payload = {**payload, "gateway_instance_id": state.instance_id}
            body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(body)

        def _authorize(self, state_change: bool = False) -> str | None:
            fingerprint = self._identity()
            if fingerprint is None:
                self._send(403, {"error": "owner certificate is not authorized"})
                return None
            if not re.fullmatch(
                r"[A-Za-z0-9_-]{43}",
                self.headers.get("X-King-Request-Nonce", ""),
            ):
                self._send(400, {"error": "missing or malformed request binding nonce"})
                return None
            if state_change and not state.nonces.accept(
                self.headers.get("X-King-Timestamp", ""),
                self.headers.get("X-King-Nonce", ""),
            ):
                self._send(409, {"error": "missing, stale, or replayed request nonce"})
                return None
            return fingerprint

        def _read_json(self) -> dict[str, Any] | None:
            if self.headers.get_content_type() != "application/json":
                self._send(415, {"error": "Content-Type must be application/json"})
                return None
            try:
                length = int(self.headers.get("Content-Length", "-1"))
            except ValueError:
                length = -1
            if length < 2 or length > MAX_BODY_BYTES:
                self._send(413, {"error": f"request body must be between 2 and {MAX_BODY_BYTES} bytes"})
                return None
            try:
                value = json.loads(self.rfile.read(length))
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._send(400, {"error": "invalid JSON"})
                return None
            if not isinstance(value, dict) or set(value) != {"config"} or not isinstance(value["config"], dict):
                self._send(400, {"error": "body must contain exactly one object field: config"})
                return None
            return value["config"]

        def do_GET(self) -> None:
            fingerprint = self._authorize()
            if fingerprint is None:
                return
            if self.path == "/v1/health":
                self._send(200, {"service": "king-gateway-agent", "authenticated": True})
            elif self.path == "/v1/status":
                self._send(200, {"frr": collect_frr_status(
                    state.traffic_interface, state.traffic_probe_target,
                )})
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:
            fingerprint = self._authorize()
            if fingerprint is None:
                return
            if self.path not in ("/v1/config/validate", "/v1/config/apply"):
                self._send(404, {"error": "not found"})
                return
            document = self._read_json()
            if document is None:
                return
            if not state.nonces.accept(
                self.headers.get("X-King-Timestamp", ""),
                self.headers.get("X-King-Nonce", ""),
            ):
                self._send(409, {"error": "missing, stale, or replayed request nonce"})
                return
            digest = config_digest(document)
            action = self.path.rsplit("/", 1)[-1]
            try:
                with state.lock:
                    compiled = frr.compile_frr_config(document)
                    if self.path.endswith("/validate"):
                        message = frr.validate_with_vtysh(compiled, apply=False, config_path=state.config_path)
                    else:
                        message = frr.validate_with_vtysh(
                            compiled, apply=True, backup_dir=state.backup_dir,
                            config_path=state.config_path,
                        )
                state.audit(action, fingerprint, digest, "success", message)
                self._send(200, {
                    "result": "validated" if action == "validate" else "applied",
                    "config_sha256": digest,
                    "message": message,
                    "runtime_adjacency_verified": False,
                })
            except Exception as exc:
                state.audit(action, fingerprint, digest, "failed", str(exc))
                self._send(422, {"error": str(exc), "config_sha256": digest})

    return Handler


def http_server_class(host: str):
    if ":" in host:
        class IPv6ThreadingHTTPServer(ThreadingHTTPServer):
            address_family = socket.AF_INET6
        return IPv6ThreadingHTTPServer
    return ThreadingHTTPServer


def serve(args: argparse.Namespace) -> None:
    fingerprints = parse_fingerprints(args.owner_fingerprints)
    if args.host not in ("127.0.0.1", "::1", "localhost") and not args.allow_remote:
        raise ValueError("non-loopback bind requires explicit --allow-remote")
    if not Path(args.ca).is_file() or not Path(args.cert).is_file() or not Path(args.key).is_file():
        raise ValueError("CA, server certificate and private key files must exist")
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.load_cert_chain(args.cert, args.key)
    context.load_verify_locations(cafile=args.ca)
    context.verify_mode = ssl.CERT_REQUIRED
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    server = http_server_class(args.host)((args.host, args.port), make_handler(AgentState(
        fingerprints, Path(args.config_path), Path(args.backup_dir), Path(args.audit_log),
        args.traffic_interface, args.traffic_probe_target,
    )))
    server.daemon_threads = True
    server.socket = context.wrap_socket(server.socket, server_side=True)
    try:
        print(f"KING gateway agent listening on {args.host}:{args.port} (mTLS, owner fingerprint allowlist)")
        server.serve_forever(poll_interval=0.5)
    finally:
        server.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9443)
    parser.add_argument("--allow-remote", action="store_true")
    parser.add_argument("--ca", required=True, help="trusted client CA certificate PEM")
    parser.add_argument("--cert", required=True, help="gateway server certificate PEM")
    parser.add_argument("--key", required=True, help="gateway server private key PEM")
    parser.add_argument("--owner-fingerprints", required=True, help="comma-separated SHA-256 fingerprints of owner client certificates")
    parser.add_argument("--config-path", default="/etc/frr/frr.conf")
    parser.add_argument("--backup-dir", default="/var/backups/king-frr")
    parser.add_argument("--audit-log", default="/var/log/king-gateway/audit.jsonl")
    parser.add_argument("--traffic-interface", help="owner-managed tunnel interface for active data-plane evidence")
    parser.add_argument("--traffic-probe-target", help="owner-managed unicast IP reachable through that tunnel")
    args = parser.parse_args()
    if bool(args.traffic_interface) != bool(args.traffic_probe_target):
        parser.error("--traffic-interface and --traffic-probe-target must be supplied together")
    if not 1 <= args.port <= 65535:
        parser.error("--port must be between 1 and 65535")
    try:
        serve(args)
        return 0
    except (OSError, ValueError, ssl.SSLError) as exc:
        print(f"KING-GATEWAY-ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
