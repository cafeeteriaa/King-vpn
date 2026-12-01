#!/usr/bin/env python3
"""Compile operator-owned BGP/OSPF topology data into an FRRouting config.

Default mode only generates and validates. Applying to a local gateway requires
--apply, root privileges and an installed FRR vtysh binary.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ConfigError(ValueError):
    pass


def _asn(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 0xFFFFFFFF:
        raise ConfigError(f"{field} must be a valid 32-bit ASN")
    return value


def _router_id(value: Any, field: str) -> str:
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError as exc:
        raise ConfigError(f"{field} must be an IPv4 router-id") from exc
    if address.version != 4 or address.is_unspecified or address.is_multicast:
        raise ConfigError(f"{field} must be a usable IPv4 router-id")
    return str(address)


def _prefix(value: Any, field: str, version: int | None = None) -> str:
    try:
        network = ipaddress.ip_network(str(value), strict=True)
    except ValueError as exc:
        raise ConfigError(f"{field} must be a canonical network prefix: {value}") from exc
    if version is not None and network.version != version:
        raise ConfigError(f"{field} must contain IPv{version} prefixes only")
    if network.is_multicast:
        raise ConfigError(f"{field} cannot contain multicast prefixes")
    return str(network)


def _area(value: Any, field: str) -> str:
    text = str(value)
    try:
        if "." in text:
            return str(ipaddress.IPv4Address(text))
        number = int(text, 10)
        if not 0 <= number <= 0xFFFFFFFF:
            raise ValueError
        return str(number)
    except ValueError as exc:
        raise ConfigError(f"{field} must be a valid OSPF area ID") from exc


def _interface(value: Any, field: str) -> str:
    text = str(value)
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", text):
        raise ConfigError(f"{field} must be a valid Linux interface name")
    return text


def _prefix_list(name: str, prefixes: list[str], version: int) -> list[str]:
    command = "ip" if version == 4 else "ipv6"
    return [
        f"{command} prefix-list {name} seq {index * 10} permit {prefix}"
        for index, prefix in enumerate(prefixes, start=1)
    ]


def compile_frr_config(document: dict[str, Any]) -> str:
    if not isinstance(document, dict):
        raise ConfigError("top-level configuration must be an object")
    hostname = str(document.get("hostname", "king-gateway"))
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,63}", hostname):
        raise ConfigError("hostname contains unsupported characters")
    router_id = _router_id(document.get("router_id"), "router_id")
    lines = [f"hostname {hostname}", "service integrated-vtysh-config", "!", ""]

    bgp = document.get("bgp")
    if bgp is not None:
        if not isinstance(bgp, dict):
            raise ConfigError("bgp must be an object")
        local_as = _asn(bgp.get("local_as"), "bgp.local_as")
        networks = sorted({_prefix(p, "bgp.networks") for p in bgp.get("networks", [])})
        neighbors = bgp.get("neighbors", [])
        if not isinstance(neighbors, list):
            raise ConfigError("bgp.neighbors must be an array")
        normalized = []
        seen = set()
        for index, peer in enumerate(neighbors):
            if not isinstance(peer, dict):
                raise ConfigError(f"bgp.neighbors[{index}] must be an object")
            try:
                address = ipaddress.ip_address(str(peer.get("address")))
            except ValueError as exc:
                raise ConfigError(f"bgp.neighbors[{index}].address is invalid") from exc
            if str(address) in seen:
                raise ConfigError(f"duplicate BGP neighbor: {address}")
            seen.add(str(address))
            remote_as = _asn(peer.get("remote_as"), f"bgp.neighbors[{index}].remote_as")
            families = peer.get("families", ["ipv4"])
            if not isinstance(families, list) or not families or not set(families) <= {"ipv4", "ipv6"}:
                raise ConfigError(f"bgp.neighbors[{index}].families must contain ipv4 and/or ipv6")
            description = peer.get("description")
            if description and not re.fullmatch(r"[A-Za-z0-9 _.-]{1,80}", str(description)):
                raise ConfigError("BGP neighbor description contains unsupported characters")
            normalized.append((address, remote_as, sorted(set(families)), bool(peer.get("bfd")), peer))

        # Prefix-lists and route-maps must be defined in global config mode.
        bindings = []
        for address, _, families, _, peer in normalized:
            for version in (4, 6):
                family = f"ipv{version}"
                if family not in families:
                    continue
                for direction in ("import", "export"):
                    key = f"{family}_{direction}_prefixes"
                    prefixes = peer.get(key, [])
                    if not isinstance(prefixes, list):
                        raise ConfigError(f"{key} must be an array")
                    checked = sorted({_prefix(p, key, version) for p in prefixes})
                    if checked:
                        suffix = "IN" if direction == "import" else "OUT"
                        tag = str(address).replace(":", "_").replace(".", "_")
                        name = f"KING-{family.upper()}-{suffix}-{tag}"
                        route_map = f"KING-{family.upper()}-{suffix}-RM-{tag}"
                        lines.extend(_prefix_list(name, checked, version))
                        match = "ip" if version == 4 else "ipv6"
                        lines += [f"route-map {route_map} permit 10",
                                  f" match {match} address prefix-list {name}"]
                        bindings.append((address, family, direction, route_map))
        if bindings:
            lines.append("!")
        lines += [f"router bgp {local_as}", f" bgp router-id {router_id}"]
        for address, remote_as, _, bfd, peer in normalized:
            lines.append(f" neighbor {address} remote-as {remote_as}")
            if peer.get("description"):
                lines.append(f" neighbor {address} description {peer['description']}")
            if bfd:
                lines.append(f" neighbor {address} bfd")
        for version in (4, 6):
            family = f"ipv{version}"
            peers = [item for item in normalized if family in item[2]]
            family_networks = [network for network in networks
                               if ipaddress.ip_network(network).version == version]
            if not peers and not family_networks:
                continue
            lines.append(f" address-family {family} unicast")
            for network in family_networks:
                lines.append(f"  network {network}")
            for address, _, _, _, _ in peers:
                lines.append(f"  neighbor {address} activate")
            for address, bound_family, direction, route_map in bindings:
                if bound_family == family:
                    lines.append(
                        f"  neighbor {address} route-map {route_map} "
                        f"{'in' if direction == 'import' else 'out'}"
                    )
            lines.append(" exit-address-family")
        lines += ["!", ""]

    ospf = document.get("ospf")
    if ospf is not None:
        if not isinstance(ospf, dict):
            raise ConfigError("ospf must be an object")
        ospf_id = _router_id(ospf.get("router_id", router_id), "ospf.router_id")
        v2, v3 = ospf.get("v2", {}), ospf.get("v3", {})
        for key, block in (("ospf.v2", v2), ("ospf.v3", v3)):
            if not isinstance(block, dict) or not isinstance(block.get("interfaces", []), list):
                raise ConfigError(f"{key} must contain an interfaces array")
        if v2.get("interfaces"):
            lines += ["router ospf", f" ospf router-id {ospf_id}"]
            for index, item in enumerate(v2["interfaces"]):
                name = _interface(item.get("name"), f"ospf.v2.interfaces[{index}].name")
                area = _area(item.get("area", "0.0.0.0"), f"ospf.v2.interfaces[{index}].area")
                lines += [f"interface {name}", f" ip ospf area {area}"]
                if item.get("bfd"):
                    lines.append(" ip ospf bfd")
                if item.get("passive"):
                    lines.append(" ip ospf passive")
                if item.get("cost") is not None:
                    cost = item["cost"]
                    if isinstance(cost, bool) or not isinstance(cost, int) or not 1 <= cost <= 65535:
                        raise ConfigError("OSPFv2 interface cost must be between 1 and 65535")
                    lines.append(f" ip ospf cost {cost}")
            lines += ["!", ""]
        if v3.get("interfaces"):
            lines += ["router ospf6", f" ospf6 router-id {ospf_id}"]
            for index, item in enumerate(v3["interfaces"]):
                name = _interface(item.get("name"), f"ospf.v3.interfaces[{index}].name")
                area = _area(item.get("area", "0.0.0.0"), f"ospf.v3.interfaces[{index}].area")
                lines += [f"interface {name}", f" ipv6 ospf6 area {area}"]
                if item.get("bfd"):
                    lines.append(" ipv6 ospf6 bfd")
                if item.get("passive"):
                    lines.append(" ipv6 ospf6 passive")
                if item.get("cost") is not None:
                    cost = item["cost"]
                    if isinstance(cost, bool) or not isinstance(cost, int) or not 1 <= cost <= 65535:
                        raise ConfigError("OSPFv3 interface cost must be between 1 and 65535")
                    lines.append(f" ipv6 ospf6 cost {cost}")
            lines += ["!", ""]

    if bgp is None and ospf is None:
        raise ConfigError("configure at least one of bgp or ospf")
    return "\n".join(lines).rstrip() + "\n"


def validate_with_vtysh(config: str, apply: bool = False,
                        backup_dir: Path | None = None) -> str:
    binary = shutil.which("vtysh")
    if not binary:
        raise RuntimeError("vtysh not found; install FRRouting on the target Linux gateway")
    with tempfile.NamedTemporaryFile("w", encoding="utf-8", prefix="king-frr-",
                                     suffix=".conf", delete=False) as handle:
        os.chmod(handle.name, 0o600)
        handle.write(config)
        candidate = Path(handle.name)
    try:
        subprocess.run([binary, "-C", "-f", str(candidate)], check=True,
                       capture_output=True, text=True)
        if not apply:
            return "FRR syntax validation passed; running configuration unchanged."
        if os.geteuid() != 0:
            raise RuntimeError("--apply requires root privileges on the gateway")
        root = backup_dir or Path("/var/backups/king-frr")
        root.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup = root / f"frr-running-{stamp}.conf"
        running = subprocess.run([binary, "-c", "show running-config"], check=True,
                                 capture_output=True, text=True)
        backup.write_text(running.stdout, encoding="utf-8")
        os.chmod(backup, 0o600)
        try:
            subprocess.run([binary, "-f", str(candidate)], check=True,
                           capture_output=True, text=True)
            subprocess.run([binary, "-c", "write memory"], check=True,
                           capture_output=True, text=True)
        except Exception:
            subprocess.run([binary, "-f", str(backup)], check=False,
                           capture_output=True, text=True)
            subprocess.run([binary, "-c", "write memory"], check=False,
                           capture_output=True, text=True)
            raise
        return f"FRR config applied; previous config backed up at {backup}."
    finally:
        candidate.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path, help="operator-owned topology JSON")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--apply", action="store_true",
                        help="apply locally through vtysh after validation")
    parser.add_argument("--backup-dir", type=Path)
    args = parser.parse_args()
    try:
        document = json.loads(args.config.read_text(encoding="utf-8"))
        config = compile_frr_config(document)
        if args.output:
            args.output.write_text(config, encoding="utf-8")
            os.chmod(args.output, 0o600)
        result = validate_with_vtysh(config, apply=args.apply, backup_dir=args.backup_dir)
        print(result)
        if not args.output:
            print(config)
        return 0
    except (OSError, json.JSONDecodeError, ConfigError, RuntimeError,
            subprocess.CalledProcessError) as exc:
        print(f"KING-FRR-ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
