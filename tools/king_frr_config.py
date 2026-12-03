#!/usr/bin/env python3
"""Compile and optionally apply owner-managed BGP/OSPF configuration via FRR."""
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

MANAGED_BEGIN = "! KING VPN MANAGED ROUTING BEGIN"
MANAGED_END = "! KING VPN MANAGED ROUTING END"


class ConfigError(ValueError):
    pass


def merge_managed_region(existing: str, generated: str) -> str:
    """Replace only KING's marked region, preserving unrelated FRR config."""
    begin_count = existing.count(MANAGED_BEGIN)
    end_count = existing.count(MANAGED_END)
    if begin_count != end_count or begin_count > 1:
        raise ConfigError("existing FRR config has malformed KING managed-region markers")
    if begin_count == 1:
        start = existing.index(MANAGED_BEGIN)
        end = existing.index(MANAGED_END, start) + len(MANAGED_END)
        return existing[:start] + generated.rstrip() + existing[end:]
    separator = "" if not existing or existing.endswith("\n") else "\n"
    return existing + separator + generated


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
    router_id = _router_id(document.get("router_id"), "router_id")
    lines = [MANAGED_BEGIN, "!"]
    bgp = document.get("bgp")
    ospf = document.get("ospf")
    bfd = document.get("bfd", {})
    net_melli = document.get("net_melli", {})
    if bgp is None and ospf is None:
        raise ConfigError("configure at least one of bgp or ospf")
    if not isinstance(net_melli, dict) or set(net_melli) - {
        "enabled", "active_profile", "domestic_neighbors", "international_neighbors",
        "domestic_local_preference", "international_local_preference",
        "domestic_bfd_profile", "international_bfd_profile",
        "domestic_ospf_interfaces", "international_ospf_interfaces",
        "domestic_ospf_bfd_profile", "international_ospf_bfd_profile",
        "domestic_ospf_bfd_quick", "international_ospf_bfd_quick",
        "domestic_ospf_cost", "international_ospf_cost",
        "domestic_bgp_bfd_strict", "international_bgp_bfd_strict",
        "domestic_bgp_bfd_strict_hold_time", "international_bgp_bfd_strict_hold_time",
    }:
        raise ConfigError("net_melli contains unsupported options")
    if net_melli:
        if not isinstance(net_melli.get("enabled", True), bool):
            raise ConfigError("net_melli.enabled must be a boolean")
        active_net_profile = net_melli.get("active_profile", "domestic")
        if not isinstance(active_net_profile, str) or active_net_profile not in {"global", "domestic"}:
            raise ConfigError("net_melli.active_profile must be global or domestic")
        for key in (
            "domestic_neighbors", "international_neighbors",
            "domestic_ospf_interfaces", "international_ospf_interfaces",
        ):
            if not isinstance(net_melli.get(key, []), list):
                raise ConfigError(f"net_melli.{key} must be an array")
        for key in ("domestic_ospf_bfd_quick", "international_ospf_bfd_quick"):
            if key in net_melli and not isinstance(net_melli[key], bool):
                raise ConfigError(f"net_melli.{key} must be a boolean")
        for key in ("domestic_ospf_cost", "international_ospf_cost"):
            value = net_melli.get(key)
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535
            ):
                raise ConfigError(f"net_melli.{key} must be between 1 and 65535")
        for role in ("domestic", "international"):
            strict_key = f"{role}_bgp_bfd_strict"
            hold_key = f"{role}_bgp_bfd_strict_hold_time"
            if strict_key in net_melli and not isinstance(net_melli[strict_key], bool):
                raise ConfigError(f"net_melli.{strict_key} must be a boolean")
            hold_time = net_melli.get(hold_key)
            if hold_time is not None and (
                isinstance(hold_time, bool) or not isinstance(hold_time, int)
                or not 0 <= hold_time <= 65535
            ):
                raise ConfigError(f"net_melli.{hold_key} must be between 0 and 65535 seconds")
            if hold_time is not None and net_melli.get(strict_key) is not True:
                raise ConfigError(f"net_melli.{hold_key} requires {strict_key}=true")
        for key in ("domestic_local_preference", "international_local_preference"):
            value = net_melli.get(key)
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF):
                raise ConfigError(f"net_melli.{key} must be between 0 and 4294967295")
    if not isinstance(bfd, dict) or set(bfd) - {"profiles", "peers", "static_routes", "key_chains"}:
        raise ConfigError("bfd must contain only profiles, peers, static_routes and key_chains")
    bfd_key_chains = bfd.get("key_chains", [])
    if not isinstance(bfd_key_chains, list):
        raise ConfigError("bfd.key_chains must be an array")
    normalized_bfd_key_chains = []
    key_chain_names = set()
    for index, key_chain in enumerate(bfd_key_chains):
        if not isinstance(key_chain, dict) or set(key_chain) - {"name", "keys"}:
            raise ConfigError(f"bfd.key_chains[{index}] must contain only name and keys")
        chain_name = key_chain.get("name")
        if not isinstance(chain_name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", chain_name):
            raise ConfigError(f"bfd.key_chains[{index}].name is invalid")
        if chain_name in key_chain_names:
            raise ConfigError(f"duplicate BFD key chain: {chain_name}")
        key_chain_names.add(chain_name)
        raw_keys = key_chain.get("keys", [])
        if not isinstance(raw_keys, list) or not raw_keys:
            raise ConfigError(f"bfd.key_chains[{index}].keys must be a non-empty array")
        checked_keys = []
        seen_key_ids = set()
        for key_index, key in enumerate(raw_keys):
            if not isinstance(key, dict) or set(key) - {"id", "key_string", "key_env", "algorithm"}:
                raise ConfigError(f"bfd.key_chains[{index}].keys[{key_index}] contains unsupported options")
            key_id = key.get("id")
            direct_secret = key.get("key_string")
            env_name = key.get("key_env")
            algorithm = key.get("algorithm", "sha-1")
            if isinstance(key_id, bool) or not isinstance(key_id, int) or not 0 <= key_id <= 255:
                raise ConfigError("BFD authentication key id must be between 0 and 255")
            if (direct_secret is None) == (env_name is None):
                raise ConfigError("BFD key must define exactly one of key_string or key_env")
            if env_name is not None:
                if not isinstance(env_name, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,127}", env_name):
                    raise ConfigError("BFD key_env must be an uppercase environment variable name")
                secret = os.environ.get(env_name)
                if secret is None:
                    raise ConfigError(f"required BFD key environment variable is not set: {env_name}")
            else:
                secret = direct_secret
            if key_id in seen_key_ids:
                raise ConfigError(f"duplicate BFD authentication key id {key_id} in {chain_name}")
            seen_key_ids.add(key_id)
            if not isinstance(algorithm, str) or algorithm not in {"cleartext", "sha-1", "hmac-sha-1"}:
                raise ConfigError("BFD authentication algorithm must be cleartext, sha-1 or hmac-sha-1")
            max_secret_bytes = 16 if algorithm == "cleartext" else 20
            if (not isinstance(secret, str) or not secret or len(secret.encode("utf-8")) > max_secret_bytes
                    or not re.fullmatch(r"[A-Za-z0-9._~+/=-]+", secret)):
                raise ConfigError(f"BFD authentication key for {algorithm} must be 1-{max_secret_bytes} safe UTF-8 bytes")
            checked_keys.append((key_id, secret, algorithm))
        normalized_bfd_key_chains.append((chain_name, checked_keys))
    bfd_profiles = bfd.get("profiles", [])
    bfd_peers = bfd.get("peers", [])
    bfd_static_routes = bfd.get("static_routes", [])
    if (not isinstance(bfd_profiles, list) or not isinstance(bfd_peers, list)
            or not isinstance(bfd_static_routes, list)):
        raise ConfigError("bfd.profiles, bfd.peers and bfd.static_routes must be arrays")
    profile_names = set()
    normalized_bfd_profiles = []
    for index, profile in enumerate(bfd_profiles):
        if not isinstance(profile, dict):
            raise ConfigError(f"bfd.profiles[{index}] must be an object")
        allowed_profile_keys = {
            "name", "receive_interval", "transmit_interval", "detect_multiplier",
            "echo_receive_interval", "echo_transmit_interval", "minimum_ttl", "echo_mode",
            "demand_mode", "passive_mode", "log_session_changes",
            "authentication_key_chain", "authentication_meticulous",
        }
        if set(profile) - allowed_profile_keys:
            raise ConfigError(f"bfd.profiles[{index}] contains unsupported options")
        name = profile.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", name):
            raise ConfigError(f"bfd.profiles[{index}].name is invalid")
        if name in profile_names:
            raise ConfigError(f"duplicate BFD profile: {name}")
        profile_names.add(name)
        values = {}
        for key, minimum, maximum in (
            ("receive_interval", 10, 4294967),
            ("transmit_interval", 10, 4294967),
            ("detect_multiplier", 1, 255),
            ("minimum_ttl", 1, 254),
            ("echo_receive_interval", 0, 4294967),
            ("echo_transmit_interval", 10, 4294967),
        ):
            value = profile.get(key)
            if value is not None:
                if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                    raise ConfigError(f"bfd profile {key} must be between {minimum} and {maximum}")
                values[key] = value
        for key in ("echo_mode", "demand_mode", "passive_mode", "log_session_changes", "authentication_meticulous"):
            value = profile.get(key, False)
            if not isinstance(value, bool):
                raise ConfigError(f"bfd profile {key} must be a boolean")
            values[key] = value
        auth_chain = profile.get("authentication_key_chain")
        if auth_chain is not None and (not isinstance(auth_chain, str) or auth_chain not in key_chain_names):
            raise ConfigError(f"BFD profile {name} references an unknown authentication key chain")
        if profile.get("authentication_meticulous", False):
            chain = next((keys for chain_name, keys in normalized_bfd_key_chains if chain_name == auth_chain), [])
            if not auth_chain or not any(algorithm in {"sha-1", "hmac-sha-1"} for _, _, algorithm in chain):
                raise ConfigError(f"BFD profile {name} meticulous authentication requires a SHA-1 or HMAC-SHA-1 key chain")
        if auth_chain:
            values["authentication_key_chain"] = auth_chain
        normalized_bfd_profiles.append((name, values))
    net_melli_roles = {}
    if net_melli.get("enabled", bool(net_melli)):
        if not isinstance(bgp, dict):
            raise ConfigError("enabled net_melli requires a BGP instance")
        for role, key, profile_key in (
            ("domestic", "domestic_neighbors", "domestic_bfd_profile"),
            ("international", "international_neighbors", "international_bfd_profile"),
        ):
            profile = net_melli.get(profile_key)
            if profile is not None and (not isinstance(profile, str) or profile not in profile_names):
                raise ConfigError(f"net_melli.{profile_key} references an unknown BFD profile")
            strict = net_melli.get(f"{role}_bgp_bfd_strict")
            strict_hold_time = net_melli.get(f"{role}_bgp_bfd_strict_hold_time")
            for raw_address in net_melli.get(key, []):
                try:
                    address = str(ipaddress.ip_address(str(raw_address)))
                except ValueError as exc:
                    raise ConfigError(f"net_melli.{key} contains an invalid peer address") from exc
                if address in net_melli_roles:
                    raise ConfigError(f"Net Melli peer {address} cannot be both domestic and international")
                net_melli_roles[address] = (role, profile, strict, strict_hold_time)
        net_melli_ospf_roles = {}
        for role, key, profile_key in (
            ("domestic", "domestic_ospf_interfaces", "domestic_ospf_bfd_profile"),
            ("international", "international_ospf_interfaces", "international_ospf_bfd_profile"),
        ):
            profile = net_melli.get(profile_key, net_melli.get(
                "domestic_bfd_profile" if role == "domestic" else "international_bfd_profile"
            ))
            if profile is not None and (not isinstance(profile, str) or profile not in profile_names):
                raise ConfigError(f"net_melli.{profile_key} references an unknown BFD profile")
            for raw_name in net_melli.get(key, []):
                name = _interface(raw_name, f"net_melli.{key}")
                if name in net_melli_ospf_roles:
                    raise ConfigError(f"Net Melli OSPF interface {name} cannot be both domestic and international")
                active_profile = net_melli.get("active_profile", "domestic")
                default_costs = (
                    {"domestic": 10, "international": 100}
                    if active_profile == "domestic"
                    else {"domestic": 100, "international": 10}
                )
                role_cost = net_melli.get(f"{role}_ospf_cost", default_costs[role])
                net_melli_ospf_roles[name] = (
                    role,
                    profile,
                    net_melli.get(f"{role}_ospf_bfd_quick", True),
                    role_cost,
                )
        if not net_melli_roles and not net_melli_ospf_roles:
            raise ConfigError("enabled net_melli requires at least one classified BGP neighbor or OSPF interface")
    else:
        net_melli_ospf_roles = {}
    normalized_bfd_peers = []
    auto_bfd_peers = []
    seen_bfd_peers = set()
    for index, peer in enumerate(bfd_peers):
        if not isinstance(peer, dict):
            raise ConfigError(f"bfd.peers[{index}] must be an object")
        allowed_peer_keys = {
            "address", "multihop", "local_address", "interface", "vrf", "profile",
            "receive_interval", "transmit_interval", "detect_multiplier", "minimum_ttl", "shutdown",
            "echo_receive_interval", "echo_transmit_interval", "echo_mode", "demand_mode",
            "passive_mode", "log_session_changes", "label",
            "authentication_key_chain", "authentication_meticulous",
        }
        if set(peer) - allowed_peer_keys:
            raise ConfigError(f"bfd.peers[{index}] contains unsupported options")
        try:
            address = ipaddress.ip_address(str(peer.get("address")))
        except ValueError as exc:
            raise ConfigError(f"bfd.peers[{index}].address is invalid") from exc
        if str(address) in seen_bfd_peers:
            raise ConfigError(f"duplicate BFD peer: {address}")
        seen_bfd_peers.add(str(address))
        multihop = peer.get("multihop", False)
        shutdown = peer.get("shutdown", False)
        if not isinstance(multihop, bool) or not isinstance(shutdown, bool):
            raise ConfigError("BFD peer multihop and shutdown must be booleans")
        local_address = peer.get("local_address")
        if local_address is not None:
            try:
                local_ip = ipaddress.ip_address(str(local_address))
            except ValueError as exc:
                raise ConfigError("BFD peer local_address is invalid") from exc
            if local_ip.version != address.version:
                raise ConfigError("BFD peer local_address must use the same IP family as address")
            local_address = str(local_ip)
        if address.version == 6 and multihop and local_address is None:
            raise ConfigError("IPv6 multihop BFD peers require local_address")
        interface = peer.get("interface")
        if interface is not None:
            interface = _interface(interface, f"bfd.peers[{index}].interface")
        vrf = peer.get("vrf")
        if vrf is not None and (not isinstance(vrf, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", vrf)):
            raise ConfigError("BFD peer vrf is invalid")
        label = peer.get("label")
        if label is not None and (not isinstance(label, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,32}", label)):
            raise ConfigError("BFD peer label must be 1-32 alphanumeric, underscore, dot or hyphen characters")
        profile = peer.get("profile")
        if profile is not None and (not isinstance(profile, str) or profile not in profile_names):
            raise ConfigError(f"BFD peer references unknown or invalid profile: {profile}")
        values = {}
        for key, minimum, maximum in (
            ("receive_interval", 10, 4294967),
            ("transmit_interval", 10, 4294967),
            ("detect_multiplier", 1, 255),
            ("minimum_ttl", 1, 254),
            ("echo_receive_interval", 0, 4294967),
            ("echo_transmit_interval", 10, 4294967),
        ):
            value = peer.get(key)
            if value is not None:
                if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                    raise ConfigError(f"BFD peer {key} must be between {minimum} and {maximum}")
                values[key] = value
        if "minimum_ttl" in values and not multihop:
            raise ConfigError("BFD minimum_ttl is valid only for multihop peers")
        peer_modes = {}
        for key in ("echo_mode", "demand_mode", "passive_mode", "log_session_changes", "authentication_meticulous"):
            if key in peer:
                if not isinstance(peer[key], bool):
                    raise ConfigError(f"BFD peer {key} must be a boolean")
                peer_modes[key] = peer[key]
        effective_echo = peer_modes.get(
            "echo_mode",
            next((profile_values.get("echo_mode", False) for profile_name, profile_values in normalized_bfd_profiles
                  if profile_name == profile), False),
        )
        if multihop and effective_echo:
            raise ConfigError("BFD echo-mode is not supported for multihop peers by FRR")
        auth_chain = peer.get("authentication_key_chain")
        inherited_auth_chain = next((v.get("authentication_key_chain") for n, v in normalized_bfd_profiles if n == profile), None)
        if auth_chain is not None and (not isinstance(auth_chain, str) or auth_chain not in key_chain_names):
            raise ConfigError(f"BFD peer {address} references an unknown authentication key chain")
        if peer.get("authentication_meticulous", False):
            effective_chain = auth_chain or inherited_auth_chain
            chain = next((keys for chain_name, keys in normalized_bfd_key_chains if chain_name == effective_chain), [])
            if not effective_chain or not any(algorithm in {"sha-1", "hmac-sha-1"} for _, _, algorithm in chain):
                raise ConfigError(f"BFD peer {address} meticulous authentication requires a SHA-1 or HMAC-SHA-1 key chain")
        if auth_chain:
            values["authentication_key_chain"] = auth_chain
        values.update(peer_modes)
        normalized_bfd_peers.append((address, multihop, local_address, interface, vrf, profile, values, shutdown, label))
    normalized_bfd_static_routes = []
    seen_bfd_routes = set()
    for index, route in enumerate(bfd_static_routes):
        if not isinstance(route, dict):
            raise ConfigError(f"bfd.static_routes[{index}] must be an object")
        allowed_route_keys = {"prefix", "gateway", "multihop", "source", "from_prefix", "profile"}
        if set(route) - allowed_route_keys:
            raise ConfigError(f"bfd.static_routes[{index}] contains unsupported options")
        prefix = _prefix(route.get("prefix"), f"bfd.static_routes[{index}].prefix")
        network = ipaddress.ip_network(prefix)
        try:
            gateway = ipaddress.ip_address(str(route.get("gateway")))
        except ValueError as exc:
            raise ConfigError(f"bfd.static_routes[{index}].gateway is invalid") from exc
        if gateway.version != network.version:
            raise ConfigError("BFD monitored route gateway must match the route prefix IP family")
        multihop = route.get("multihop", False)
        if not isinstance(multihop, bool):
            raise ConfigError("BFD static route multihop must be a boolean")
        source = route.get("source")
        if source is not None:
            try:
                source_ip = ipaddress.ip_address(str(source))
            except ValueError as exc:
                raise ConfigError("BFD static route source is invalid") from exc
            if source_ip.version != network.version:
                raise ConfigError("BFD static route source must match the route prefix IP family")
            source = str(source_ip)
        from_prefix = route.get("from_prefix")
        if from_prefix is not None:
            if network.version != 6:
                raise ConfigError("BFD static route from_prefix is available only for IPv6")
            from_prefix = _prefix(from_prefix, "bfd.static_routes.from_prefix", 6)
        profile = route.get("profile")
        if profile is not None and (not isinstance(profile, str) or profile not in profile_names):
            raise ConfigError(f"BFD static route references unknown or invalid profile: {profile}")
        identity = (prefix, str(gateway), multihop, source, from_prefix)
        if identity in seen_bfd_routes:
            raise ConfigError(f"duplicate BFD monitored static route: {prefix} via {gateway}")
        seen_bfd_routes.add(identity)
        if multihop and profile is not None:
            profile_echo = next((values.get("echo_mode", False) for name, values in normalized_bfd_profiles if name == profile), False)
            if profile_echo:
                raise ConfigError("BFD echo-mode is not supported for multihop static-route monitoring")
        normalized_bfd_static_routes.append((network.version, prefix, str(gateway), multihop, source, from_prefix, profile))
    if bgp is not None:
        if not isinstance(bgp, dict):
            raise ConfigError("bgp must be an object")
        local_as = _asn(bgp.get("local_as"), "bgp.local_as")
        graceful_restart = bgp.get("graceful_restart", {})
        if isinstance(graceful_restart, bool):
            graceful_restart = {"enabled": graceful_restart}
        if not isinstance(graceful_restart, dict) or set(graceful_restart) - {"enabled", "restart_time", "stalepath_time", "select_defer_time", "rib_stale_time", "notification"}:
            raise ConfigError("bgp.graceful_restart contains unsupported options")
        for flag in ("enabled", "notification"):
            if flag in graceful_restart and not isinstance(graceful_restart[flag], bool):
                raise ConfigError(f"bgp.graceful_restart.{flag} must be a boolean")
        for key, minimum, maximum in (("restart_time", 0, 4095), ("stalepath_time", 1, 4095), ("select_defer_time", 0, 3600), ("rib_stale_time", 1, 3600)):
            value = graceful_restart.get(key)
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum):
                raise ConfigError(f"bgp.graceful_restart.{key} must be between {minimum} and {maximum}")
        llgr_stale_time = bgp.get("long_lived_graceful_restart_stale_time")
        if llgr_stale_time is not None and (
            isinstance(llgr_stale_time, bool) or not isinstance(llgr_stale_time, int)
            or not 1 <= llgr_stale_time <= 0xFFFFFFFF
        ):
            raise ConfigError("bgp.long_lived_graceful_restart_stale_time must be between 1 and 4294967295")
        for flag in ("preserve_fw_state", "graceful_shutdown"):
            if flag in bgp and not isinstance(bgp[flag], bool):
                raise ConfigError(f"bgp.{flag} must be a boolean")
        for key in ("advertisement_delay", "input_queue_limit", "output_queue_limit"):
            value = bgp.get(key)
            maximum = 3600 if key == "advertisement_delay" else 0xFFFFFFFF
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= maximum
            ):
                raise ConfigError(f"bgp.{key} must be between 1 and {maximum}")
        for key in ("maximum_paths", "maximum_paths_ibgp"):
            value = bgp.get(key)
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 128
            ):
                raise ConfigError(f"bgp.{key} must be between 1 and 128")
        for key in ("multipath_relax", "peer_type_multipath_relax", "bestpath_compare_routerid", "bestpath_med_missing_as_worst", "bestpath_aigp", "fast_convergence"):
            if key in bgp and not isinstance(bgp[key], bool):
                raise ConfigError(f"bgp.{key} must be a boolean")
        raw_networks = bgp.get("networks", [])
        if not isinstance(raw_networks, list):
            raise ConfigError("bgp.networks must be an array")
        networks = sorted({_prefix(p, "bgp.networks") for p in raw_networks})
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
            # Authentication is explicit opt-in. Never generate or prompt for a
            # peer secret when the field is absent.
            bgp_password = peer.get("password")
            if bgp_password is not None and (
                not isinstance(bgp_password, str)
                or not re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,80}", bgp_password)
            ):
                raise ConfigError(
                    f"bgp.neighbors[{index}].password must be 1-80 safe characters"
                )
            net_melli_role = net_melli_roles.get(str(address))
            if net_melli_role:
                role, role_profile, role_strict, role_strict_hold_time = net_melli_role
                peer["bfd"] = True
                if role_strict is not None:
                    if "bfd_strict" in peer and peer["bfd_strict"] != role_strict:
                        raise ConfigError(f"Net Melli BFD strict setting conflicts with BGP peer {address}")
                    peer["bfd_strict"] = role_strict
                if role_strict_hold_time is not None:
                    if ("bfd_strict_hold_time" in peer
                            and peer["bfd_strict_hold_time"] != role_strict_hold_time):
                        raise ConfigError(f"Net Melli BFD strict hold-time conflicts with BGP peer {address}")
                    peer["bfd_strict_hold_time"] = role_strict_hold_time
                # Preserve eligible GR stale routes when BFD reports a
                # control-plane-only restart; explicit peer policy wins.
                global_gr_enabled = graceful_restart.get("enabled", False)
                peer_gr_enabled = peer.get("graceful_restart") is True
                if ((global_gr_enabled or peer_gr_enabled)
                        and "bfd_check_control_plane_failure" not in peer
                        and not peer.get("bfd_strict", False)):
                    peer["bfd_check_control_plane_failure"] = True
                if role_profile is not None:
                    if peer.get("bfd_profile") not in (None, role_profile):
                        raise ConfigError(f"Net Melli BFD profile conflicts with BGP peer {address}")
                    peer["bfd_profile"] = role_profile
                policy_key = "ipv4_import_policy"
                raw_policy = peer.get(policy_key, {})
                if not isinstance(raw_policy, dict):
                    raise ConfigError(f"{policy_key} must be an object")
                policy = dict(raw_policy)
                pref_key = "domestic_local_preference" if role == "domestic" else "international_local_preference"
                default_preference = (300 if role == "domestic" else 100)
                if net_melli.get("active_profile", "domestic") == "global":
                    default_preference = 100 if role == "domestic" else 300
                preference = net_melli.get(pref_key, default_preference)
                if "local_preference" in policy and policy["local_preference"] != preference:
                    raise ConfigError(f"Net Melli local preference conflicts with {policy_key} for {address}")
                policy["local_preference"] = preference
                peer[policy_key] = policy
                peer["_king_net_melli_role"] = role
            families = peer.get("families", ["ipv4"])
            if (not isinstance(families, list) or not families
                    or any(not isinstance(item, str) for item in families)
                    or not set(families) <= {"ipv4", "ipv6"}):
                raise ConfigError(f"bgp.neighbors[{index}].families must contain ipv4 and/or ipv6")
            description = peer.get("description")
            if description and not re.fullmatch(r"[A-Za-z0-9 _.-]{1,80}", str(description)):
                raise ConfigError("BGP neighbor description contains unsupported characters")
            multihop = peer.get("ebgp_multihop")
            if multihop is not None:
                if isinstance(multihop, bool) or not isinstance(multihop, int) or not 1 <= multihop <= 255:
                    raise ConfigError("BGP ebgp_multihop must be an integer from 1 to 255")
                if remote_as == local_as:
                    raise ConfigError("BGP ebgp_multihop is valid only for an eBGP peer")
            ttl_security_hops = peer.get("ttl_security_hops")
            if ttl_security_hops is not None and (
                isinstance(ttl_security_hops, bool) or not isinstance(ttl_security_hops, int)
                or not 1 <= ttl_security_hops <= 254
            ):
                raise ConfigError("BGP ttl_security_hops must be between 1 and 254")
            if ttl_security_hops is not None and remote_as == local_as:
                raise ConfigError("BGP TTL security is intended for eBGP peers")
            allowas_in = peer.get("allowas_in")
            if allowas_in is not None and (
                isinstance(allowas_in, bool) or not isinstance(allowas_in, int)
                or not 1 <= allowas_in <= 10
            ):
                raise ConfigError("BGP allowas_in must be between 1 and 10")
            for flag in ("default_originate", "as_override", "remove_private_as", "route_server_client"):
                if flag in peer and not isinstance(peer[flag], bool):
                    raise ConfigError(f"BGP {flag} must be a boolean")
            if peer.get("route_server_client") and remote_as == local_as:
                raise ConfigError("BGP route_server_client is valid only for an eBGP peer")
            update_source = peer.get("update_source")
            if update_source is not None:
                try:
                    ipaddress.ip_address(str(update_source))
                except ValueError:
                    _interface(update_source, f"bgp.neighbors[{index}].update_source")
            timers = peer.get("timers", {})
            if not isinstance(timers, dict) or set(timers) - {"keepalive", "holdtime"}:
                raise ConfigError("BGP timers must contain only keepalive and holdtime")
            keepalive = timers.get("keepalive", 60)
            holdtime = timers.get("holdtime", 180)
            for timer_name, timer_value in (("keepalive", keepalive), ("holdtime", holdtime)):
                if isinstance(timer_value, bool) or not isinstance(timer_value, int) or not 1 <= timer_value <= 65535:
                    raise ConfigError(f"BGP {timer_name} timer must be between 1 and 65535 seconds")
            if keepalive >= holdtime:
                raise ConfigError("BGP keepalive timer must be lower than holdtime")
            maximum_prefix = peer.get("maximum_prefix")
            if maximum_prefix is not None and (
                isinstance(maximum_prefix, bool) or not isinstance(maximum_prefix, int)
                or not 1 <= maximum_prefix <= 0x7FFFFFFF
            ):
                raise ConfigError("BGP maximum_prefix must be a positive 31-bit integer")
            send_community = peer.get("send_community")
            if send_community is not None and (
                not isinstance(send_community, str)
                or send_community not in {"standard", "extended", "large", "both"}
            ):
                raise ConfigError("BGP send_community must be standard, extended, large, or both")
            for flag in ("graceful_restart", "next_hop_self", "route_reflector_client", "soft_reconfiguration_inbound", "bfd_strict", "bfd_check_control_plane_failure", "disable_addpath_rx"):
                if flag in peer and not isinstance(peer[flag], bool):
                    raise ConfigError(f"BGP {flag} must be a boolean")
            if peer.get("route_reflector_client") and remote_as != local_as:
                raise ConfigError("BGP route_reflector_client is valid only for an iBGP peer")
            addpath_tx = peer.get("addpath_tx")
            if addpath_tx is not None and addpath_tx not in ("all", "bestpath_per_as") and (
                isinstance(addpath_tx, bool) or not isinstance(addpath_tx, int) or not 1 <= addpath_tx <= 6
            ):
                raise ConfigError("BGP addpath_tx must be all, bestpath_per_as, or an integer from 1 to 6")
            addpath_rx_limit = peer.get("addpath_rx_paths_limit")
            if addpath_rx_limit is not None and (
                isinstance(addpath_rx_limit, bool) or not isinstance(addpath_rx_limit, int)
                or not 1 <= addpath_rx_limit <= 65535
            ):
                raise ConfigError("BGP addpath_rx_paths_limit must be between 1 and 65535")
            if peer.get("disable_addpath_rx") and addpath_rx_limit is not None:
                raise ConfigError("BGP disable_addpath_rx cannot be combined with addpath_rx_paths_limit")
            if "bfd" in peer and not isinstance(peer["bfd"], bool):
                raise ConfigError("BGP peer bfd must be a boolean")
            if peer.get("bfd_strict") and not peer.get("bfd"):
                raise ConfigError("BGP bfd_strict requires bfd to be enabled")
            bfd_strict_hold_time = peer.get("bfd_strict_hold_time")
            if bfd_strict_hold_time is not None and (
                isinstance(bfd_strict_hold_time, bool) or not isinstance(bfd_strict_hold_time, int)
                or not 0 <= bfd_strict_hold_time <= 65535
            ):
                raise ConfigError("BGP bfd_strict_hold_time must be between 0 and 65535 seconds")
            if bfd_strict_hold_time is not None and not peer.get("bfd_strict"):
                raise ConfigError("BGP bfd_strict_hold_time requires bfd_strict=true")
            bfd_profile = peer.get("bfd_profile")
            if bfd_profile is not None and (
                not isinstance(bfd_profile, str) or bfd_profile not in profile_names
            ):
                raise ConfigError(f"BGP peer references unknown or invalid BFD profile: {bfd_profile}")
            if bfd_profile is not None and not peer.get("bfd"):
                raise ConfigError("BGP bfd_profile requires bfd=true")
            normalized.append((address, remote_as, sorted(set(families)), bool(peer.get("bfd")), peer))

        explicit_bfd_addresses = {str(item[0]) for item in normalized_bfd_peers}
        auto_bfd_peers = [
            (address, peer) for address, _, _, enabled, peer in normalized
            if enabled and str(address) not in explicit_bfd_addresses
        ]
        for address, _, _, enabled, peer in normalized:
            if not enabled:
                continue
            if peer.get("bfd_profile") and str(address) in explicit_bfd_addresses:
                explicit_index = next(i for i, item in enumerate(normalized_bfd_peers) if str(item[0]) == str(address))
                existing = normalized_bfd_peers[explicit_index]
                if existing[5] not in (None, peer["bfd_profile"]):
                    raise ConfigError(f"BGP and explicit BFD peer profiles conflict for {address}")
                if (peer.get("ebgp_multihop") or 1) > 1 and not existing[1]:
                    raise ConfigError(f"BGP multihop peer {address} requires a multihop BFD peer")
            if (peer.get("ebgp_multihop") or 1) > 1 and peer.get("bfd_profile"):
                profile_echo = next(
                    (values.get("echo_mode", False) for name, values in normalized_bfd_profiles
                     if name == peer["bfd_profile"]),
                    False,
                )
                if profile_echo:
                    raise ConfigError(f"BFD echo-mode profile cannot be applied to multihop BGP peer {address}")
            if (peer.get("ebgp_multihop") or 1) > 1 and address.version == 6:
                explicit = next((item for item in normalized_bfd_peers if str(item[0]) == str(address)), None)
                if explicit is not None:
                    if not explicit[1] or explicit[2] is None or ipaddress.ip_address(explicit[2]).version != 6:
                        raise ConfigError(f"IPv6 multihop BFD peer {address} requires a multihop BFD peer with IPv6 local_address")
                else:
                    source = peer.get("update_source")
                    try:
                        source_ip = ipaddress.ip_address(str(source))
                    except (ValueError, TypeError):
                        raise ConfigError(f"IPv6 multihop BFD peer {address} requires an IPv6 update_source address")
                    if source_ip.version != 6:
                        raise ConfigError(f"IPv6 multihop BFD peer {address} requires an IPv6 update_source address")
        rpki = bgp.get("rpki", {})
        if not isinstance(rpki, dict):
            raise ConfigError("bgp.rpki must be an object")
        if set(rpki) - {"caches", "polling_period", "expire_interval", "retry_interval", "reject_invalid"}:
            raise ConfigError("bgp.rpki contains unsupported options")
        reject_invalid = rpki.get("reject_invalid", False)
        if not isinstance(reject_invalid, bool):
            raise ConfigError("bgp.rpki.reject_invalid must be a boolean")
        rpki_caches = rpki.get("caches", [])
        if not isinstance(rpki_caches, list):
            raise ConfigError("bgp.rpki.caches must be an array")
        if reject_invalid and not rpki_caches:
            raise ConfigError("RPKI invalid-route rejection requires at least one cache")
        rpki_timers = (
            ("polling_period", 1, 3600),
            ("expire_interval", 600, 172800),
            ("retry_interval", 1, 7200),
        )
        for key, minimum, maximum in rpki_timers:
            value = rpki.get(key)
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum
            ):
                raise ConfigError(f"bgp.rpki.{key} must be between {minimum} and {maximum}")
        normalized_caches = []
        for index, cache in enumerate(rpki_caches):
            if not isinstance(cache, dict):
                raise ConfigError(f"bgp.rpki.caches[{index}] must be an object")
            host = cache.get("host")
            if not isinstance(host, str) or not re.fullmatch(
                r"(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?)", host
            ):
                raise ConfigError(f"bgp.rpki.caches[{index}].host is invalid")
            port = cache.get("port", 3323)
            preference = cache.get("preference", 1)
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ConfigError("RPKI cache port must be an integer between 1 and 65535")
            if isinstance(preference, bool) or not isinstance(preference, int) or not 1 <= preference <= 255:
                raise ConfigError("RPKI cache preference must be an integer between 1 and 255")
            normalized_caches.append((host, port, preference))
        if normalized_caches:
            lines += ["rpki"]
            for key, _, _ in rpki_timers:
                if rpki.get(key) is not None:
                    lines.append(f" rpki {key} {rpki[key]}")
            for host, port, preference in normalized_caches:
                lines.append(f" rpki cache tcp {host} {port} preference {preference}")
            lines += [" exit", "!"]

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
                    policy_key = f"{family}_{direction}_policy"
                    policy = peer.get(policy_key, {})
                    if not isinstance(policy, dict):
                        raise ConfigError(f"{policy_key} must be an object")
                    if peer.get("_king_net_melli_role") and direction == "import":
                        net_role = peer["_king_net_melli_role"]
                        pref_key = "domestic_local_preference" if net_role == "domestic" else "international_local_preference"
                        default_preference = (300 if net_role == "domestic" else 100)
                        if net_melli.get("active_profile", "domestic") == "global":
                            default_preference = 100 if net_role == "domestic" else 300
                        net_pref = net_melli.get(pref_key, default_preference)
                        policy = dict(policy)
                        if "local_preference" in policy and policy["local_preference"] != net_pref:
                            raise ConfigError(f"Net Melli local preference conflicts with {policy_key} for {address}")
                        policy["local_preference"] = net_pref
                    if not isinstance(policy, dict):
                        raise ConfigError(f"{policy_key} must be an object")
                    allowed_policy = {"local_preference", "med", "communities", "community_additive", "as_path_prepend"}
                    if set(policy) - allowed_policy:
                        raise ConfigError(f"{policy_key} contains unsupported options")
                    local_pref = policy.get("local_preference")
                    med = policy.get("med")
                    for field, value in (("local_preference", local_pref), ("med", med)):
                        if value is not None and (
                            isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF
                        ):
                            raise ConfigError(f"{policy_key}.{field} must be between 0 and 4294967295")
                    communities = policy.get("communities", [])
                    if (not isinstance(communities, list) or any(
                        not isinstance(item, str) or not re.fullmatch(
                            r"(?:[0-9]{1,10}:[0-9]{1,10}|no-export|no-advertise|local-AS|graceful-shutdown)",
                            item
                        ) for item in communities
                    )):
                        raise ConfigError(f"{policy_key}.communities contains an invalid community")
                    additive = policy.get("community_additive", False)
                    if not isinstance(additive, bool):
                        raise ConfigError(f"{policy_key}.community_additive must be a boolean")
                    prepend = policy.get("as_path_prepend", [])
                    if not isinstance(prepend, list) or any(
                        isinstance(asn, bool) or not isinstance(asn, int) or not 1 <= asn <= 0xFFFFFFFF
                        for asn in prepend
                    ) or len(prepend) > 10:
                        raise ConfigError(f"{policy_key}.as_path_prepend must contain up to 10 valid ASNs")
                    if direction == "import" and prepend:
                        raise ConfigError(f"{policy_key}.as_path_prepend is supported only for export policy")
                    needs_rpki = direction == "import" and reject_invalid
                    if checked or policy or needs_rpki:
                        suffix = "IN" if direction == "import" else "OUT"
                        tag = str(address).replace(":", "_").replace(".", "_")
                        name = f"KING-{family.upper()}-{suffix}-{tag}"
                        route_map = f"KING-{family.upper()}-{suffix}-RM-{tag}"
                        if checked:
                            lines.extend(_prefix_list(name, checked, version))
                        match = "ip" if version == 4 else "ipv6"
                        if needs_rpki:
                            lines += [
                                f"route-map {route_map} deny 5",
                                " match rpki invalid",
                            ]
                        lines.append(f"route-map {route_map} permit 10")
                        if checked:
                            lines.append(f" match {match} address prefix-list {name}")
                        if local_pref is not None:
                            lines.append(f" set local-preference {local_pref}")
                        if med is not None:
                            lines.append(f" set metric {med}")
                        if communities:
                            suffix_additive = " additive" if additive else ""
                            lines.append(f" set community {' '.join(communities)}{suffix_additive}")
                        if prepend:
                            lines.append(f" set as-path prepend {' '.join(str(asn) for asn in prepend)}")
                        bindings.append((address, family, direction, route_map))
        if bindings:
            lines.append("!")
        lines += [f"router bgp {local_as}", f" bgp router-id {router_id}"]
        if graceful_restart.get("enabled", True):
            lines.append(" bgp graceful-restart")
            if graceful_restart.get("restart_time") is not None:
                lines.append(f" bgp graceful-restart restart-time {graceful_restart['restart_time']}")
            if graceful_restart.get("stalepath_time") is not None:
                lines.append(f" bgp graceful-restart stalepath-time {graceful_restart['stalepath_time']}")
            if graceful_restart.get("select_defer_time") is not None:
                lines.append(f" bgp graceful-restart select-defer-time {graceful_restart['select_defer_time']}")
            if graceful_restart.get("rib_stale_time") is not None:
                lines.append(f" bgp graceful-restart rib-stale-time {graceful_restart['rib_stale_time']}")
            if graceful_restart.get("notification"):
                lines.append(" bgp graceful-restart notification")
        if llgr_stale_time is not None:
            lines.append(f" bgp long-lived-graceful-restart stale-time {llgr_stale_time}")
        if bgp.get("preserve_fw_state"):
            lines.append(" bgp graceful-restart preserve-fw-state")
        if bgp.get("graceful_shutdown"):
            lines.append(" bgp graceful-shutdown")
        if bgp.get("advertisement_delay") is not None:
            lines.append(f" bgp advertisement-delay {bgp['advertisement_delay']}")
        if bgp.get("input_queue_limit") is not None:
            lines.append(f" bgp input-queue-limit {bgp['input_queue_limit']}")
        if bgp.get("output_queue_limit") is not None:
            lines.append(f" bgp output-queue-limit {bgp['output_queue_limit']}")
        if bgp.get("maximum_paths") is not None:
            lines.append(f" maximum-paths {bgp['maximum_paths']}")
        if bgp.get("maximum_paths_ibgp") is not None:
            lines.append(f" maximum-paths ibgp {bgp['maximum_paths_ibgp']}")
        if bgp.get("multipath_relax"):
            lines.append(" bgp bestpath as-path multipath-relax")
        if bgp.get("peer_type_multipath_relax"):
            lines.append(" bgp bestpath peer-type multipath-relax")
        if bgp.get("bestpath_compare_routerid"):
            lines.append(" bgp bestpath compare-routerid")
        if bgp.get("bestpath_med_missing_as_worst"):
            lines.append(" bgp bestpath med missing-as-worst")
        if bgp.get("bestpath_aigp"):
            lines.append(" bgp bestpath aigp")
        if bgp.get("fast_convergence"):
            lines.append(" bgp fast-convergence")
        for address, remote_as, _, bfd, peer in normalized:
            lines.append(f" neighbor {address} remote-as {remote_as}")
            if peer.get("description"):
                lines.append(f" neighbor {address} description {peer['description']}")
            if peer.get("password") is not None:
                lines.append(f" neighbor {address} password {peer['password']}")
            if bfd:
                if peer.get("bfd_strict"):
                    strict = f" neighbor {address} bfd strict"
                    if peer.get("bfd_strict_hold_time") is not None:
                        strict += f" hold-time {peer['bfd_strict_hold_time']}"
                    lines.append(strict)
                else:
                    lines.append(f" neighbor {address} bfd")
                if peer.get("bfd_check_control_plane_failure"):
                    lines.append(f" neighbor {address} bfd check-control-plane-failure")
                if peer.get("bfd_profile"):
                    lines.append(f" neighbor {address} bfd profile {peer['bfd_profile']}")
            if peer.get("ebgp_multihop") is not None:
                lines.append(f" neighbor {address} ebgp-multihop {peer['ebgp_multihop']}")
            if peer.get("ttl_security_hops") is not None:
                lines.append(f" neighbor {address} ttl-security hops {peer['ttl_security_hops']}")
            if peer.get("allowas_in") is not None:
                lines.append(f" neighbor {address} allowas-in {peer['allowas_in']}")
            if peer.get("default_originate"):
                lines.append(f" neighbor {address} default-originate")
            if peer.get("as_override"):
                lines.append(f" neighbor {address} as-override")
            if peer.get("remove_private_as"):
                lines.append(f" neighbor {address} remove-private-AS")
            if peer.get("route_server_client"):
                lines.append(f" neighbor {address} route-server-client")
            if peer.get("update_source") is not None:
                lines.append(f" neighbor {address} update-source {peer['update_source']}")
            timers = peer.get("timers", {})
            if "keepalive" in timers or "holdtime" in timers:
                lines.append(
                    f" neighbor {address} timers {timers.get('keepalive', 60)} {timers.get('holdtime', 180)}"
                )
            if peer.get("maximum_prefix") is not None:
                lines.append(f" neighbor {address} maximum-prefix {peer['maximum_prefix']}")
            if peer.get("graceful_restart"):
                lines.append(f" neighbor {address} graceful-restart")
            if peer.get("next_hop_self"):
                lines.append(f" neighbor {address} next-hop-self")
            if peer.get("route_reflector_client"):
                lines.append(f" neighbor {address} route-reflector-client")
            if peer.get("soft_reconfiguration_inbound"):
                lines.append(f" neighbor {address} soft-reconfiguration inbound")
            if peer.get("send_community"):
                lines.append(f" neighbor {address} send-community {peer['send_community']}")
        for version in (4, 6):
            family = f"ipv{version}"
            peers = [item for item in normalized if family in item[2]]
            family_networks = [
                network for network in networks
                if ipaddress.ip_network(network).version == version
            ]
            if not peers and not family_networks:
                continue
            lines.append(f" address-family {family} unicast")
            for network in family_networks:
                lines.append(f"  network {network}")
            for address, _, _, _, peer in peers:
                lines.append(f"  neighbor {address} activate")
                addpath_tx = peer.get("addpath_tx")
                if addpath_tx == "all":
                    lines.append(f"  neighbor {address} addpath-tx-all-paths")
                elif addpath_tx == "bestpath_per_as":
                    lines.append(f"  neighbor {address} addpath-tx-bestpath-per-AS")
                elif isinstance(addpath_tx, int) and not isinstance(addpath_tx, bool):
                    lines.append(f"  neighbor {address} addpath-tx-best-selected {addpath_tx}")
                if peer.get("disable_addpath_rx"):
                    lines.append(f"  neighbor {address} disable-addpath-rx")
                if peer.get("addpath_rx_paths_limit") is not None:
                    lines.append(f"  neighbor {address} addpath-rx-paths-limit {peer['addpath_rx_paths_limit']}")
            for address, bound_family, direction, route_map in bindings:
                if bound_family == family:
                    lines.append(
                        f"  neighbor {address} route-map {route_map} "
                        f"{'in' if direction == 'import' else 'out'}"
                    )
            lines.append(" exit-address-family")
        lines += ["!", ""]

    if normalized_bfd_key_chains:
        for chain_name, chain_keys in normalized_bfd_key_chains:
            lines.append(f"key chain {chain_name}")
            for key_id, secret, algorithm in chain_keys:
                lines += [f" key {key_id}", f"  key-string {secret}", f"  cryptographic-algorithm {algorithm}"]
            lines.append("!")
    if normalized_bfd_profiles or normalized_bfd_peers or auto_bfd_peers:
        lines.append("bfd")
        for name, values in normalized_bfd_profiles:
            lines.append(f" profile {name}")
            for key, command in (
                ("receive_interval", "receive-interval"),
                ("transmit_interval", "transmit-interval"),
                ("detect_multiplier", "detect-multiplier"),
                ("minimum_ttl", "minimum-ttl"),
                ("echo_receive_interval", "echo receive-interval"),
                ("echo_transmit_interval", "echo transmit-interval"),
            ):
                if key in values:
                    rendered = "disabled" if key == "echo_receive_interval" and values[key] == 0 else str(values[key])
                    lines.append(f"  {command} {rendered}")
            for key, command in (
                ("echo_mode", "echo-mode"),
                ("demand_mode", "demand-mode"),
                ("passive_mode", "passive-mode"),
                ("log_session_changes", "log-session-changes"),
            ):
                if values[key]:
                    lines.append(f"  {command}")
            if values.get("authentication_key_chain"):
                lines.append(f"  authentication key-chain {values['authentication_key_chain']}")
            if values.get("authentication_meticulous"):
                lines.append("  authentication algorithm meticulous")
            lines.append(" !")
        for address, multihop, local_address, interface, vrf, profile, values, shutdown, label in normalized_bfd_peers:
            peer_line = f" peer {address}"
            if multihop:
                peer_line += " multihop"
            if local_address:
                peer_line += f" local-address {local_address}"
            if interface:
                peer_line += f" interface {interface}"
            if vrf:
                peer_line += f" vrf {vrf}"
            lines.append(peer_line)
            if label:
                lines.append(f"  label {label}")
            if profile:
                lines.append(f"  profile {profile}")
            for key, command in (
                ("receive_interval", "receive-interval"),
                ("transmit_interval", "transmit-interval"),
                ("detect_multiplier", "detect-multiplier"),
                ("minimum_ttl", "minimum-ttl"),
                ("echo_receive_interval", "echo receive-interval"),
                ("echo_transmit_interval", "echo transmit-interval"),
            ):
                if key in values:
                    rendered = "disabled" if key == "echo_receive_interval" and values[key] == 0 else str(values[key])
                    lines.append(f"  {command} {rendered}")
            if values.get("authentication_key_chain"):
                lines.append(f"  authentication key-chain {values['authentication_key_chain']}")
            if values.get("authentication_meticulous"):
                lines.append("  authentication algorithm meticulous")
            for key, command in (
                ("echo_mode", "echo-mode"),
                ("demand_mode", "demand-mode"),
                ("passive_mode", "passive-mode"),
                ("log_session_changes", "log-session-changes"),
            ):
                if key in values:
                    lines.append(f"  {' ' if values[key] else 'no '}{command}")
            lines.append("  shutdown" if shutdown else "  no shutdown")
            lines.append(" !")
        for address, peer in auto_bfd_peers:
            peer_line = f" peer {address}"
            if (peer.get("ebgp_multihop") or 1) > 1:
                peer_line += " multihop"
                peer_line += f" local-address {peer['update_source']}"
            lines.append(peer_line)
            if peer.get("bfd_profile"):
                lines.append(f"  profile {peer['bfd_profile']}")
            lines.append("  no shutdown")
            lines.append(" !")
        lines += ["!", ""]
    for version, prefix, gateway, multihop, source, from_prefix, profile in normalized_bfd_static_routes:
        if version == 4:
            command = f"ip route {prefix} {gateway} bfd"
        else:
            command = f"ipv6 route {prefix}"
            if from_prefix:
                command += f" from {from_prefix}"
            command += f" {gateway} bfd"
        if multihop:
            command += " multi-hop"
        if source:
            command += f" source {source}"
        if profile:
            command += f" profile {profile}"
        lines.append(command)
    if normalized_bfd_static_routes:
        lines.append("!")

    if ospf is not None:
        if not isinstance(ospf, dict):
            raise ConfigError("ospf must be an object")
        ospf_id = _router_id(ospf.get("router_id", router_id), "ospf.router_id")
        v2, v3 = ospf.get("v2", {}), ospf.get("v3", {})
        for key, block in (("ospf.v2", v2), ("ospf.v3", v3)):
            if not isinstance(block, dict) or not isinstance(block.get("interfaces", []), list):
                raise ConfigError(f"{key} must contain an interfaces array")
        v2_interfaces = v2.get("interfaces", [])
        v2_networks = v2.get("networks", [])
        v2_area_ranges = v2.get("area_ranges", [])
        v2_areas = v2.get("areas", [])
        v2_virtual_links = v2.get("virtual_links", [])
        v2_shortcut_areas = v2.get("shortcut_areas", [])
        abr_type = v2.get("abr_type")
        if abr_type is not None and (
            not isinstance(abr_type, str) or abr_type not in {"cisco", "ibm", "shortcut", "standard"}
        ):
            raise ConfigError("OSPFv2 abr_type must be cisco, ibm, shortcut or standard")
        if (not isinstance(v2_networks, list) or not isinstance(v2_area_ranges, list)
                or not isinstance(v2_areas, list) or not isinstance(v2_virtual_links, list)
                or not isinstance(v2_shortcut_areas, list)):
            raise ConfigError("OSPFv2 networks, area_ranges, areas, virtual_links and shortcut_areas must be arrays")
        if (
            v2_interfaces or v2_networks or v2_area_ranges or v2_areas
            or v2_virtual_links or v2_shortcut_areas or abr_type is not None
            or v2.get("passive_interface_default") or v2.get("spf_timers")
            or v2.get("auto_cost_reference_bandwidth") or v2.get("maximum_paths")
            or v2.get("lsa_timers") or v2.get("max_metric_router_lsa")
        ):
            passive_names = []
            normalized_v2 = []
            for index, item in enumerate(v2_interfaces):
                if not isinstance(item, dict):
                    raise ConfigError(f"ospf.v2.interfaces[{index}] must be an object")
                name = _interface(item.get("name"), f"ospf.v2.interfaces[{index}].name")
                net_role = net_melli_ospf_roles.get(name)
                if net_role:
                    role, role_profile, quick, role_cost = net_role
                    if item.get("cost") not in (None, role_cost):
                        raise ConfigError(f"Net Melli OSPF cost conflicts on interface {name}")
                    item["cost"] = role_cost
                    if item.get("bfd_profile") not in (None, role_profile):
                        raise ConfigError(f"Net Melli OSPF BFD profile conflicts on interface {name}")
                    item["bfd"] = True
                    if role_profile is not None:
                        item["bfd_profile"] = role_profile
                    item["bfd_quick"] = quick
                area = _area(item.get("area", "0.0.0.0"), f"ospf.v2.interfaces[{index}].area")
                for flag in ("passive", "bfd", "mtu_ignore", "bfd_quick"):
                    if flag in item and not isinstance(item[flag], bool):
                        raise ConfigError(f"OSPFv2 interface {flag} must be a boolean")
                auth_key = item.get("authentication_key")
                auth_key_id = item.get("authentication_key_id")
                if auth_key is None and auth_key_id is not None:
                    raise ConfigError(
                        "OSPFv2 authentication_key_id requires authentication_key"
                    )
                if auth_key is not None and (
                    not isinstance(auth_key, str)
                    or not re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,16}", auth_key)
                ):
                    raise ConfigError(
                        "OSPFv2 authentication_key must be 1-16 safe characters"
                    )
                if auth_key_id is not None and (
                    isinstance(auth_key_id, bool)
                    or not isinstance(auth_key_id, int)
                    or not 1 <= auth_key_id <= 255
                ):
                    raise ConfigError(
                        "OSPFv2 authentication_key_id must be between 1 and 255"
                    )
                if auth_key is not None:
                    item["authentication_key_id"] = auth_key_id or 1
                if item.get("passive", False):
                    passive_names.append(name)
                normalized_v2.append((name, area, item))
            checked_networks = []
            for index, item in enumerate(v2_networks):
                if not isinstance(item, dict):
                    raise ConfigError(f"ospf.v2.networks[{index}] must be an object")
                prefix = _prefix(item.get("prefix"), f"ospf.v2.networks[{index}].prefix", 4)
                area = _area(item.get("area", "0.0.0.0"), f"ospf.v2.networks[{index}].area")
                checked_networks.append((prefix, area))
            checked_ranges = []
            for index, item in enumerate(v2_area_ranges):
                if not isinstance(item, dict):
                    raise ConfigError(f"ospf.v2.area_ranges[{index}] must be an object")
                prefix = _prefix(item.get("prefix"), f"ospf.v2.area_ranges[{index}].prefix", 4)
                area = _area(item.get("area"), f"ospf.v2.area_ranges[{index}].area")
                checked_ranges.append((prefix, area))
            checked_areas = []
            seen_areas = set()
            for index, item in enumerate(v2_areas):
                if not isinstance(item, dict):
                    raise ConfigError(f"ospf.v2.areas[{index}] must be an object")
                area = _area(item.get("id"), f"ospf.v2.areas[{index}].id")
                if area in seen_areas:
                    raise ConfigError(f"duplicate OSPFv2 area definition: {area}")
                seen_areas.add(area)
                area_type = item.get("type")
                if area_type not in {"stub", "nssa"}:
                    raise ConfigError("OSPFv2 area type must be stub or nssa")
                no_summary = item.get("no_summary", False)
                if not isinstance(no_summary, bool):
                    raise ConfigError("OSPFv2 area no_summary must be a boolean")
                default_cost = item.get("default_cost")
                if default_cost is not None and (
                    isinstance(default_cost, bool) or not isinstance(default_cost, int)
                    or not 0 <= default_cost <= 16777215
                ):
                    raise ConfigError("OSPFv2 area default_cost must be between 0 and 16777215")
                nssa_default = item.get("default_information_originate", False)
                if not isinstance(nssa_default, bool):
                    raise ConfigError("OSPFv2 NSSA default_information_originate must be a boolean")
                if area_type == "stub" and nssa_default:
                    raise ConfigError("default_information_originate is available only for NSSA areas")
                if area_type == "nssa" and no_summary:
                    raise ConfigError("OSPFv2 NSSA no_summary is not supported by this FRR configuration compiler")
                suppress_fa = item.get("suppress_fa", False)
                if not isinstance(suppress_fa, bool):
                    raise ConfigError("OSPFv2 area suppress_fa must be a boolean")
                if suppress_fa and area_type != "nssa":
                    raise ConfigError("OSPFv2 suppress_fa is valid only for NSSA areas")
                checked_areas.append((area, area_type, no_summary, default_cost, nssa_default, suppress_fa))
            area_types = {area: area_type for area, area_type, *_ in checked_areas}
            checked_shortcut_areas = []
            seen_shortcut_areas = set()
            for index, raw_area in enumerate(v2_shortcut_areas):
                area = _area(raw_area, f"ospf.v2.shortcut_areas[{index}]")
                if area in seen_shortcut_areas:
                    raise ConfigError(f"duplicate OSPFv2 shortcut area: {area}")
                if area_types.get(area) in {"stub", "nssa"}:
                    raise ConfigError(f"OSPFv2 shortcut area {area} cannot be stub or NSSA")
                if abr_type != "shortcut":
                    raise ConfigError("OSPFv2 shortcut_areas requires abr_type=shortcut")
                seen_shortcut_areas.add(area)
                checked_shortcut_areas.append(area)
            checked_virtual_links = []
            seen_virtual_links = set()
            for index, item in enumerate(v2_virtual_links):
                if not isinstance(item, dict) or set(item) - {
                    "transit_area", "router_id", "hello_interval", "dead_interval",
                    "retransmit_interval", "transmit_delay",
                }:
                    raise ConfigError(f"ospf.v2.virtual_links[{index}] contains unsupported options")
                transit_area = _area(item.get("transit_area"), f"ospf.v2.virtual_links[{index}].transit_area")
                peer_router_id = _router_id(item.get("router_id"), f"ospf.v2.virtual_links[{index}].router_id")
                if transit_area in {"0", "0.0.0.0"}:
                    raise ConfigError("OSPFv2 virtual-link transit_area must be a non-backbone area")
                if peer_router_id == ospf_id:
                    raise ConfigError("OSPFv2 virtual-link router_id must identify a remote router")
                if area_types.get(transit_area) in {"stub", "nssa"}:
                    raise ConfigError("OSPFv2 virtual-link transit area cannot be stub or NSSA")
                identity = (transit_area, peer_router_id)
                if identity in seen_virtual_links:
                    raise ConfigError(f"duplicate OSPFv2 virtual link: {transit_area}/{peer_router_id}")
                seen_virtual_links.add(identity)
                timers = {}
                for key in ("hello_interval", "dead_interval", "retransmit_interval", "transmit_delay"):
                    value = item.get(key)
                    if value is not None and (
                        isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 65535
                    ):
                        raise ConfigError(f"OSPFv2 virtual-link {key} must be between 1 and 65535")
                    if value is not None:
                        timers[key] = value
                if timers.get("dead_interval", 40) <= timers.get("hello_interval", 10):
                    raise ConfigError("OSPFv2 virtual-link dead_interval must exceed hello_interval")
                checked_virtual_links.append((transit_area, peer_router_id, timers))
            v2_nssa_ranges = v2.get("nssa_ranges", [])
            if not isinstance(v2_nssa_ranges, list):
                raise ConfigError("OSPFv2 nssa_ranges must be an array")
            checked_nssa_ranges = []
            nssa_area_ids = {area for area, area_type, *_ in checked_areas if area_type == "nssa"}
            for index, item in enumerate(v2_nssa_ranges):
                if not isinstance(item, dict):
                    raise ConfigError(f"ospf.v2.nssa_ranges[{index}] must be an object")
                prefix = _prefix(item.get("prefix"), f"ospf.v2.nssa_ranges[{index}].prefix", 4)
                area = _area(item.get("area"), f"ospf.v2.nssa_ranges[{index}].area")
                advertise = item.get("advertise", True)
                cost = item.get("cost")
                if area not in nssa_area_ids:
                    raise ConfigError(f"OSPFv2 NSSA range references an area not configured as NSSA: {area}")
                if not isinstance(advertise, bool):
                    raise ConfigError("OSPFv2 NSSA range advertise must be a boolean")
                if cost is not None and (
                    isinstance(cost, bool) or not isinstance(cost, int) or not 0 <= cost <= 16777215
                ):
                    raise ConfigError("OSPFv2 NSSA range cost must be between 0 and 16777215")
                if not advertise and cost is not None:
                    raise ConfigError("OSPFv2 NSSA range cannot combine not-advertise with cost")
                checked_nssa_ranges.append((area, prefix, advertise, cost))
            spf_timers = v2.get("spf_timers", {})
            if not isinstance(spf_timers, dict) or set(spf_timers) - {"initial_delay", "initial_holdtime", "maximum_holdtime"}:
                raise ConfigError("OSPFv2 spf_timers must contain initial_delay, initial_holdtime and maximum_holdtime")
            spf_values = [spf_timers.get(key, default) for key, default in (
                ("initial_delay", 200), ("initial_holdtime", 400), ("maximum_holdtime", 10000)
            )]
            if spf_timers and (
                any(isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 600000
                    for value in spf_values)
                or spf_values[0] > spf_values[1] or spf_values[1] > spf_values[2]
            ):
                raise ConfigError("OSPFv2 SPF timers must be ordered values from 0 to 600000 milliseconds")
            reference_bw = v2.get("auto_cost_reference_bandwidth")
            if reference_bw is not None and (
                isinstance(reference_bw, bool) or not isinstance(reference_bw, int)
                or not 1 <= reference_bw <= 4294967
            ):
                raise ConfigError("OSPFv2 auto_cost_reference_bandwidth must be between 1 and 4294967 Mbps")
            maximum_paths = v2.get("maximum_paths")
            if maximum_paths is not None and (
                isinstance(maximum_paths, bool) or not isinstance(maximum_paths, int)
                or not 1 <= maximum_paths <= 64
            ):
                raise ConfigError("OSPFv2 maximum_paths must be between 1 and 64")
            lsa_timers = v2.get("lsa_timers", {})
            if not isinstance(lsa_timers, dict) or set(lsa_timers) - {"throttle_all", "min_arrival"}:
                raise ConfigError("OSPFv2 lsa_timers supports throttle_all and min_arrival")
            for timer_name, timer_value in lsa_timers.items():
                if (isinstance(timer_value, bool) or not isinstance(timer_value, int)
                        or not 0 <= timer_value <= 5000):
                    raise ConfigError(f"OSPFv2 LSA timer {timer_name} must be between 0 and 5000 milliseconds")
            max_metric = v2.get("max_metric_router_lsa", {})
            if isinstance(max_metric, bool):
                max_metric = {"administrative": max_metric}
            if not isinstance(max_metric, dict) or set(max_metric) - {"administrative", "on_startup", "on_shutdown"}:
                raise ConfigError("OSPFv2 max_metric_router_lsa supports administrative, on_startup and on_shutdown")
            administrative = max_metric.get("administrative", False)
            if not isinstance(administrative, bool):
                raise ConfigError("OSPFv2 max_metric_router_lsa administrative must be a boolean")
            if administrative and any(max_metric.get(key) is not None for key in ("on_startup", "on_shutdown")):
                raise ConfigError("OSPFv2 administrative max-metric cannot be combined with startup/shutdown timers")
            for key, minimum, maximum in (("on_startup", 5, 86400), ("on_shutdown", 5, 100)):
                value = max_metric.get(key)
                if value is not None and (
                    isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum
                ):
                    raise ConfigError(f"OSPFv2 max_metric_router_lsa {key} must be between {minimum} and {maximum} seconds")
            if "passive_interface_default" in v2 and not isinstance(v2["passive_interface_default"], bool):
                raise ConfigError("OSPFv2 passive_interface_default must be a boolean")
            lines += ["router ospf", f" ospf router-id {ospf_id}"]
            if abr_type is not None:
                lines.append(f" ospf abr-type {abr_type}")
            if spf_timers:
                lines.append(f" timers throttle spf {spf_values[0]} {spf_values[1]} {spf_values[2]}")
            if reference_bw is not None:
                lines.append(f" auto-cost reference-bandwidth {reference_bw}")
            if maximum_paths is not None:
                lines.append(f" maximum-paths {maximum_paths}")
            if "throttle_all" in lsa_timers:
                lines.append(f" timers throttle lsa all {lsa_timers['throttle_all']}")
            if "min_arrival" in lsa_timers:
                lines.append(f" timers lsa min-arrival {lsa_timers['min_arrival']}")
            if administrative:
                lines.append(" max-metric router-lsa administrative")
            else:
                if max_metric.get("on_startup") is not None:
                    lines.append(f" max-metric router-lsa on-startup {max_metric['on_startup']}")
                if max_metric.get("on_shutdown") is not None:
                    lines.append(f" max-metric router-lsa on-shutdown {max_metric['on_shutdown']}")
            if v2.get("passive_interface_default"):
                lines.append(" passive-interface default")
                for name, _, item in normalized_v2:
                    if not item.get("passive", False):
                        lines.append(f" no passive-interface {name}")
            else:
                for name in passive_names:
                    lines.append(f" passive-interface {name}")
            for prefix, area in checked_networks:
                lines.append(f" network {prefix} area {area}")
            for prefix, area in checked_ranges:
                lines.append(f" area {area} range {prefix}")
            for area in checked_shortcut_areas:
                lines.append(f" area {area} shortcut")
            for transit_area, peer_router_id, timers in checked_virtual_links:
                lines.append(f" area {transit_area} virtual-link {peer_router_id}")
                for key, command in (
                    ("hello_interval", "hello-interval"),
                    ("dead_interval", "dead-interval"),
                    ("retransmit_interval", "retransmit-interval"),
                    ("transmit_delay", "transmit-delay"),
                ):
                    if key in timers:
                        lines.append(f"  {command} {timers[key]}")
            for area, area_type, no_summary, default_cost, nssa_default, suppress_fa in checked_areas:
                if area_type == "stub":
                    lines.append(f" area {area} stub" + (" no-summary" if no_summary else ""))
                else:
                    lines.append(f" area {area} nssa" + (" no-summary" if no_summary else ""))
                    if suppress_fa:
                        lines.append(f" area {area} nssa suppress-fa")
                    if nssa_default:
                        lines.append(f" area {area} nssa default-information-originate")
                if default_cost is not None:
                    lines.append(f" area {area} default-cost {default_cost}")
            for area, prefix, advertise, cost in checked_nssa_ranges:
                command = f" area {area} nssa range {prefix}"
                if not advertise:
                    command += " not-advertise"
                elif cost is not None:
                    command += f" cost {cost}"
                lines.append(command)
            if v2.get("default_information_originate"):
                if not isinstance(v2["default_information_originate"], bool):
                    raise ConfigError("OSPFv2 default_information_originate must be a boolean")
                lines.append(" default-information originate")
            lines.append("!")
            for index, (name, area, item) in enumerate(normalized_v2):
                lines += [f"interface {name}", f" ip ospf area {area}"]
                if item.get("authentication_key") is not None:
                    lines.append(" ip ospf authentication message-digest")
                    lines.append(
                        f" ip ospf message-digest-key {item['authentication_key_id']} "
                        f"md5 {item['authentication_key']}"
                    )
                if item.get("bfd"):
                    multiplier = item.get("bfd_multiplier")
                    min_rx = item.get("bfd_min_rx_interval")
                    min_tx = item.get("bfd_min_tx_interval")
                    if multiplier is not None and (
                        isinstance(multiplier, bool) or not isinstance(multiplier, int) or not 1 <= multiplier <= 255
                    ):
                        raise ConfigError("OSPFv2 bfd_multiplier must be between 1 and 255")
                    for key, value in (("bfd_min_rx_interval", min_rx), ("bfd_min_tx_interval", min_tx)):
                        if value is not None and (
                            isinstance(value, bool) or not isinstance(value, int) or not 10 <= value <= 4294967
                        ):
                            raise ConfigError(f"OSPFv2 {key} must be between 10 and 4294967")
                    command = " ip ospf bfd"
                    if multiplier is not None or min_rx is not None or min_tx is not None:
                        command += f" {multiplier or 3} {min_rx or 300} {min_tx or 300}"
                    if item.get("bfd_quick"):
                        command += " quick"
                    lines.append(command)
                    if item.get("bfd_profile"):
                        if not isinstance(item["bfd_profile"], str) or item["bfd_profile"] not in profile_names:
                            raise ConfigError(f"OSPFv2 interface references unknown or invalid BFD profile: {item['bfd_profile']}")
                        lines.append(f" ip ospf bfd profile {item['bfd_profile']}")
                elif any(item.get(key) is not None for key in ("bfd_profile", "bfd_quick", "bfd_multiplier", "bfd_min_rx_interval", "bfd_min_tx_interval")):
                    raise ConfigError("OSPFv2 BFD tuning requires bfd=true")
                if item.get("cost") is not None:
                    cost = item["cost"]
                    if isinstance(cost, bool) or not isinstance(cost, int) or not 1 <= cost <= 65535:
                        raise ConfigError("OSPFv2 interface cost must be between 1 and 65535")
                    lines.append(f" ip ospf cost {cost}")
                for key, command, minimum, maximum in (
                    ("hello_interval", "hello-interval", 1, 65535),
                    ("dead_interval", "dead-interval", 1, 65535),
                    ("retransmit_interval", "retransmit-interval", 1, 65535),
                    ("transmit_delay", "transmit-delay", 1, 65535),
                    ("priority", "priority", 0, 255),
                ):
                    if item.get(key) is not None:
                        value = item[key]
                        if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                            raise ConfigError(f"OSPFv2 {key} must be between {minimum} and {maximum}")
                        lines.append(f" ip ospf {command} {value}")
                network_type = item.get("network_type")
                if network_type is not None:
                    if not isinstance(network_type, str) or network_type not in {"broadcast", "non-broadcast", "point-to-point", "point-to-multipoint"}:
                        raise ConfigError("OSPFv2 network_type is invalid")
                    lines.append(f" ip ospf network {network_type}")
                if item.get("mtu_ignore"):
                    lines.append(" ip ospf mtu-ignore")
                lines.append("!")
            lines.append("")
        v3_interfaces = v3.get("interfaces", [])
        v3_areas = v3.get("areas", [])
        v3_area_ranges = v3.get("area_ranges", [])
        if not isinstance(v3_areas, list) or not isinstance(v3_area_ranges, list):
            raise ConfigError("OSPFv3 areas and area_ranges must be arrays")
        v3_spf_timers = v3.get("spf_timers", {})
        if not isinstance(v3_spf_timers, dict) or set(v3_spf_timers) - {"initial_delay", "initial_holdtime", "maximum_holdtime"}:
            raise ConfigError("OSPFv3 spf_timers must contain initial_delay, initial_holdtime and maximum_holdtime")
        v3_spf_values = [v3_spf_timers.get(key, default) for key, default in (
            ("initial_delay", 200), ("initial_holdtime", 400), ("maximum_holdtime", 10000)
        )]
        if v3_spf_timers and (
            any(isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 600000
                for value in v3_spf_values)
            or v3_spf_values[0] > v3_spf_values[1] or v3_spf_values[1] > v3_spf_values[2]
        ):
            raise ConfigError("OSPFv3 SPF timers must be ordered values from 0 to 600000 milliseconds")
        v3_lsa_min_arrival = v3.get("lsa_min_arrival")
        if v3_lsa_min_arrival is not None and (
            isinstance(v3_lsa_min_arrival, bool) or not isinstance(v3_lsa_min_arrival, int)
            or not 0 <= v3_lsa_min_arrival <= 600000
        ):
            raise ConfigError("OSPFv3 lsa_min_arrival must be between 0 and 600000 milliseconds")
        v3_reference_bw = v3.get("auto_cost_reference_bandwidth")
        if v3_reference_bw is not None and (
            isinstance(v3_reference_bw, bool) or not isinstance(v3_reference_bw, int)
            or not 1 <= v3_reference_bw <= 4294967
        ):
            raise ConfigError("OSPFv3 auto_cost_reference_bandwidth must be between 1 and 4294967 Mbps")
        v3_maximum_paths = v3.get("maximum_paths")
        if v3_maximum_paths is not None and (
            isinstance(v3_maximum_paths, bool) or not isinstance(v3_maximum_paths, int)
            or not 1 <= v3_maximum_paths <= 64
        ):
            raise ConfigError("OSPFv3 maximum_paths must be between 1 and 64")
        v3_graceful_restart = v3.get("graceful_restart", {})
        if isinstance(v3_graceful_restart, bool):
            v3_graceful_restart = {"enabled": v3_graceful_restart}
        if not isinstance(v3_graceful_restart, dict) or set(v3_graceful_restart) - {"enabled", "grace_period", "helper_enabled", "helper_router_id", "helper_strict_lsa_checking", "helper_supported_grace_time", "helper_planned_only"}:
            raise ConfigError("OSPFv3 graceful_restart contains unsupported options")
        if "enabled" in v3_graceful_restart and not isinstance(v3_graceful_restart["enabled"], bool):
            raise ConfigError("OSPFv3 graceful_restart.enabled must be a boolean")
        if "helper_enabled" in v3_graceful_restart and not isinstance(v3_graceful_restart["helper_enabled"], bool):
            raise ConfigError("OSPFv3 graceful_restart.helper_enabled must be a boolean")
        for flag in ("helper_strict_lsa_checking", "helper_planned_only"):
            if flag in v3_graceful_restart and not isinstance(v3_graceful_restart[flag], bool):
                raise ConfigError(f"OSPFv3 graceful_restart.{flag} must be a boolean")
        for key, minimum, maximum in (("grace_period", 1, 1800), ("helper_supported_grace_time", 10, 1800)):
            value = v3_graceful_restart.get(key)
            if value is not None and (isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum):
                raise ConfigError(f"OSPFv3 graceful_restart.{key} must be between {minimum} and {maximum}")
        helper_router_id = v3_graceful_restart.get("helper_router_id")
        if helper_router_id is not None:
            try:
                helper_router_id = str(ipaddress.IPv4Address(helper_router_id))
            except ipaddress.AddressValueError as exc:
                raise ConfigError("OSPFv3 graceful_restart.helper_router_id must be an IPv4 router ID") from exc
        if helper_router_id is not None and not v3_graceful_restart.get("helper_enabled", True):
            raise ConfigError("OSPFv3 helper_router_id requires helper_enabled=true")
        v3_write_multiplier = v3.get("write_multiplier")
        if v3_write_multiplier is not None and (
            isinstance(v3_write_multiplier, bool) or not isinstance(v3_write_multiplier, int)
            or not 1 <= v3_write_multiplier <= 100
        ):
            raise ConfigError("OSPFv3 write_multiplier must be between 1 and 100")
        for flag in ("default_information_originate", "stub_router_administrative", "log_adjacency_changes"):
            if flag in v3 and not isinstance(v3[flag], bool):
                raise ConfigError(f"OSPFv3 {flag} must be a boolean")
        normalized_v3_areas = []
        seen_v3_areas = set()
        for index, item in enumerate(v3_areas):
            if not isinstance(item, dict):
                raise ConfigError(f"ospf.v3.areas[{index}] must be an object")
            area = _area(item.get("id"), f"ospf.v3.areas[{index}].id")
            if area in seen_v3_areas:
                raise ConfigError(f"duplicate OSPFv3 area definition: {area}")
            seen_v3_areas.add(area)
            area_type = item.get("type")
            if area_type != "nssa":
                raise ConfigError("OSPFv3 area type currently supports nssa; normal areas need no area stanza")
            no_summary = item.get("no_summary", False)
            default_originate = item.get("default_information_originate", False)
            metric_type = item.get("metric_type")
            metric = item.get("metric")
            if not isinstance(no_summary, bool) or not isinstance(default_originate, bool):
                raise ConfigError("OSPFv3 NSSA flags must be booleans")
            if metric_type is not None and (
                isinstance(metric_type, bool) or not isinstance(metric_type, int) or metric_type not in (1, 2)
            ):
                raise ConfigError("OSPFv3 NSSA metric_type must be 1 or 2")
            if metric is not None and (
                isinstance(metric, bool) or not isinstance(metric, int) or not 0 <= metric <= 16777214
            ):
                raise ConfigError("OSPFv3 NSSA metric must be between 0 and 16777214")
            normalized_v3_areas.append((area, no_summary, default_originate, metric_type, metric))
        normalized_v3_ranges = []
        for index, item in enumerate(v3_area_ranges):
            if not isinstance(item, dict):
                raise ConfigError(f"ospf.v3.area_ranges[{index}] must be an object")
            prefix = _prefix(item.get("prefix"), f"ospf.v3.area_ranges[{index}].prefix", 6)
            area = _area(item.get("area"), f"ospf.v3.area_ranges[{index}].area")
            advertise = item.get("advertise", True)
            cost = item.get("cost")
            if not isinstance(advertise, bool):
                raise ConfigError("OSPFv3 area range advertise must be a boolean")
            if cost is not None and (
                isinstance(cost, bool) or not isinstance(cost, int) or not 0 <= cost <= 16777215
            ):
                raise ConfigError("OSPFv3 area range cost must be between 0 and 16777215")
            if not advertise and cost is not None:
                raise ConfigError("OSPFv3 area range cannot combine not-advertise with cost")
            normalized_v3_ranges.append((area, prefix, advertise, cost))
        v3_summary_addresses = v3.get("summary_addresses", [])
        if not isinstance(v3_summary_addresses, list):
            raise ConfigError("OSPFv3 summary_addresses must be an array")
        normalized_v3_summaries = []
        seen_v3_summaries = set()
        for index, item in enumerate(v3_summary_addresses):
            if not isinstance(item, dict):
                raise ConfigError(f"ospf.v3.summary_addresses[{index}] must be an object")
            prefix = _prefix(item.get("prefix"), f"ospf.v3.summary_addresses[{index}].prefix", 6)
            advertise = item.get("advertise", True)
            tag = item.get("tag")
            metric = item.get("metric")
            metric_type = item.get("metric_type")
            if prefix in seen_v3_summaries:
                raise ConfigError(f"duplicate OSPFv3 summary address: {prefix}")
            seen_v3_summaries.add(prefix)
            if not isinstance(advertise, bool):
                raise ConfigError("OSPFv3 summary address advertise must be a boolean")
            if tag is not None and (
                isinstance(tag, bool) or not isinstance(tag, int) or not 1 <= tag <= 4294967295
            ):
                raise ConfigError("OSPFv3 summary address tag must be between 1 and 4294967295")
            if metric is not None and (
                isinstance(metric, bool) or not isinstance(metric, int) or not 0 <= metric <= 16777215
            ):
                raise ConfigError("OSPFv3 summary address metric must be between 0 and 16777215")
            if metric_type is not None and (
                isinstance(metric_type, bool) or not isinstance(metric_type, int) or metric_type not in (1, 2)
            ):
                raise ConfigError("OSPFv3 summary address metric_type must be 1 or 2")
            if not advertise and any(value is not None for value in (tag, metric, metric_type)):
                raise ConfigError("OSPFv3 no-advertise summary cannot combine tag or metric attributes")
            normalized_v3_summaries.append((prefix, advertise, tag, metric, metric_type))
        v3_aggregation_timer = v3.get("aggregation_timer")
        if v3_aggregation_timer is not None and (
            isinstance(v3_aggregation_timer, bool) or not isinstance(v3_aggregation_timer, int)
            or not 5 <= v3_aggregation_timer <= 1800
        ):
            raise ConfigError("OSPFv3 aggregation_timer must be between 5 and 1800 seconds")
        v3_nssa_ranges = v3.get("nssa_ranges", [])
        if not isinstance(v3_nssa_ranges, list):
            raise ConfigError("OSPFv3 nssa_ranges must be an array")
        v3_nssa_area_ids = {area for area, *_ in normalized_v3_areas}
        normalized_v3_nssa_ranges = []
        for index, item in enumerate(v3_nssa_ranges):
            if not isinstance(item, dict):
                raise ConfigError(f"ospf.v3.nssa_ranges[{index}] must be an object")
            prefix = _prefix(item.get("prefix"), f"ospf.v3.nssa_ranges[{index}].prefix", 6)
            area = _area(item.get("area"), f"ospf.v3.nssa_ranges[{index}].area")
            advertise = item.get("advertise", True)
            cost = item.get("cost")
            if area not in v3_nssa_area_ids:
                raise ConfigError(f"OSPFv3 NSSA range references an area not configured as NSSA: {area}")
            if not isinstance(advertise, bool):
                raise ConfigError("OSPFv3 NSSA range advertise must be a boolean")
            if cost is not None and (
                isinstance(cost, bool) or not isinstance(cost, int) or not 0 <= cost <= 16777215
            ):
                raise ConfigError("OSPFv3 NSSA range cost must be between 0 and 16777215")
            if not advertise and cost is not None:
                raise ConfigError("OSPFv3 NSSA range cannot combine not-advertise with cost")
            normalized_v3_nssa_ranges.append((area, prefix, advertise, cost))
        if (v3_interfaces or v3_areas or v3_area_ranges or v3_nssa_ranges or v3_summary_addresses
                or v3_aggregation_timer is not None or v3_spf_timers
                or v3_reference_bw is not None or v3_maximum_paths is not None
                or v3_lsa_min_arrival is not None
                or v3_write_multiplier is not None or v3.get("default_information_originate")
                or v3.get("stub_router_administrative") or v3.get("log_adjacency_changes")
                or v3_graceful_restart):
            lines += ["router ospf6", f" ospf6 router-id {ospf_id}"]
            if v3_spf_timers:
                lines.append(f" timers throttle spf {v3_spf_values[0]} {v3_spf_values[1]} {v3_spf_values[2]}")
            if v3_lsa_min_arrival is not None:
                lines.append(f" timers lsa min-arrival {v3_lsa_min_arrival}")
            if v3_reference_bw is not None:
                lines.append(f" auto-cost reference-bandwidth {v3_reference_bw}")
            if v3_maximum_paths is not None:
                lines.append(f" maximum-paths {v3_maximum_paths}")
            if v3_graceful_restart.get("enabled", False):
                command = " graceful-restart"
                if v3_graceful_restart.get("grace_period") is not None:
                    command += f" grace-period {v3_graceful_restart['grace_period']}"
                lines.append(command)
            if v3_graceful_restart.get("helper_enabled", bool(
                helper_router_id or v3_graceful_restart.get("helper_strict_lsa_checking")
                or v3_graceful_restart.get("helper_supported_grace_time") is not None
                or v3_graceful_restart.get("helper_planned_only")
            )):
                command = " graceful-restart helper enable"
                if helper_router_id:
                    command += f" {helper_router_id}"
                lines.append(command)
            if v3_graceful_restart.get("helper_strict_lsa_checking"):
                lines.append(" graceful-restart helper strict-lsa-checking")
            if v3_graceful_restart.get("helper_supported_grace_time") is not None:
                lines.append(f" graceful-restart helper supported-grace-time {v3_graceful_restart['helper_supported_grace_time']}")
            if v3_graceful_restart.get("helper_planned_only"):
                lines.append(" graceful-restart helper planned-only")
            if v3_write_multiplier is not None:
                lines.append(f" write-multiplier {v3_write_multiplier}")
            if v3.get("default_information_originate"):
                lines.append(" default-information originate")
            if v3.get("stub_router_administrative"):
                lines.append(" stub-router administrative")
            if v3.get("log_adjacency_changes"):
                lines.append(" log-adjacency-changes")
            if v3_aggregation_timer is not None:
                lines.append(f" aggregation timer {v3_aggregation_timer}")
            for prefix, advertise, tag, metric, metric_type in normalized_v3_summaries:
                command = f" summary-address {prefix}"
                if not advertise:
                    command += " no-advertise"
                else:
                    if tag is not None:
                        command += f" tag {tag}"
                    if metric is not None:
                        command += f" metric {metric}"
                    if metric_type is not None:
                        command += f" metric-type {metric_type}"
                lines.append(command)
            for area, no_summary, default_originate, metric_type, metric in normalized_v3_areas:
                command = f" area {area} nssa"
                if no_summary:
                    command += " no-summary"
                if default_originate:
                    command += " default-information-originate"
                    if metric_type is not None:
                        command += f" metric-type {metric_type}"
                    if metric is not None:
                        command += f" metric {metric}"
                lines.append(command)
            for area, prefix, advertise, cost in normalized_v3_ranges:
                command = f" area {area} range {prefix}"
                if not advertise:
                    command += " not-advertise"
                elif cost is not None:
                    command += f" cost {cost}"
                lines.append(command)
            for area, prefix, advertise, cost in normalized_v3_nssa_ranges:
                command = f" area {area} nssa range {prefix}"
                if not advertise:
                    command += " not-advertise"
                elif cost is not None:
                    command += f" cost {cost}"
                lines.append(command)
            lines.append("!")
            for index, item in enumerate(v3_interfaces):
                if not isinstance(item, dict):
                    raise ConfigError(f"ospf.v3.interfaces[{index}] must be an object")
                name = _interface(item.get("name"), f"ospf.v3.interfaces[{index}].name")
                net_role = net_melli_ospf_roles.get(name)
                if net_role:
                    role, role_profile, _, role_cost = net_role
                    if item.get("cost") not in (None, role_cost):
                        raise ConfigError(f"Net Melli OSPF cost conflicts on interface {name}")
                    item["cost"] = role_cost
                    if item.get("bfd_profile") not in (None, role_profile):
                        raise ConfigError(f"Net Melli OSPF BFD profile conflicts on interface {name}")
                    item["bfd"] = True
                    if role_profile is not None:
                        item["bfd_profile"] = role_profile
                area = _area(item.get("area", "0.0.0.0"), f"ospf.v3.interfaces[{index}].area")
                for flag in ("passive", "bfd", "mtu_ignore"):
                    if flag in item and not isinstance(item[flag], bool):
                        raise ConfigError(f"OSPFv3 interface {flag} must be a boolean")
                lines += [f"interface {name}", f" ipv6 ospf6 area {area}"]
                if item.get("bfd"):
                    if item.get("bfd_profile"):
                        if not isinstance(item["bfd_profile"], str) or item["bfd_profile"] not in profile_names:
                            raise ConfigError(f"OSPFv3 interface references unknown or invalid BFD profile: {item['bfd_profile']}")
                        lines.append(f" ipv6 ospf6 bfd profile {item['bfd_profile']}")
                    else:
                        lines.append(" ipv6 ospf6 bfd")
                elif item.get("bfd_profile") is not None:
                    raise ConfigError("OSPFv3 BFD profile requires bfd=true")
                if item.get("passive"):
                    lines.append(" ipv6 ospf6 passive")
                if item.get("cost") is not None:
                    cost = item["cost"]
                    if isinstance(cost, bool) or not isinstance(cost, int) or not 1 <= cost <= 65535:
                        raise ConfigError("OSPFv3 interface cost must be between 1 and 65535")
                    lines.append(f" ipv6 ospf6 cost {cost}")
                for key, command, minimum, maximum in (
                    ("hello_interval", "hello-interval", 1, 65535),
                    ("dead_interval", "dead-interval", 1, 65535),
                    ("retransmit_interval", "retransmit-interval", 1, 65535),
                    ("transmit_delay", "transmit-delay", 1, 65535),
                    ("priority", "priority", 0, 255),
                ):
                    if item.get(key) is not None:
                        value = item[key]
                        if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
                            raise ConfigError(f"OSPFv3 {key} must be between {minimum} and {maximum}")
                        lines.append(f" ipv6 ospf6 {command} {value}")
                network_type = item.get("network_type")
                if network_type is not None:
                    if not isinstance(network_type, str) or network_type not in {"broadcast", "point-to-point", "point-to-multipoint"}:
                        raise ConfigError("OSPFv3 network_type is invalid")
                    lines.append(f" ipv6 ospf6 network {network_type}")
                if item.get("mtu_ignore"):
                    lines.append(" ipv6 ospf6 mtu-ignore")
                lines.append("!")
            lines.append("")

    if not any(line.startswith("router bgp ") or line == "router ospf" or line == "router ospf6" for line in lines):
        raise ConfigError("at least one active BGP/OSPF protocol instance is required")
    lines.append(MANAGED_END)
    return "\n".join(lines).rstrip() + "\n"


def _atomic_write(path: Path, content: str, mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.king-", dir=path.parent)
    temp_path = Path(temporary)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp_path, path)
        directory_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temp_path.unlink(missing_ok=True)


def validate_with_vtysh(
    config: str,
    apply: bool = False,
    backup_dir: Path | None = None,
    config_path: Path = Path("/etc/frr/frr.conf"),
) -> str:
    binary = shutil.which("vtysh")
    if not binary:
        raise RuntimeError("vtysh not found; install FRRouting on the target Linux gateway")
    with tempfile.NamedTemporaryFile(
        "w", encoding="utf-8", prefix="king-frr-", suffix=".conf", delete=False
    ) as handle:
        os.chmod(handle.name, 0o600)
        handle.write(config)
        candidate = Path(handle.name)
    try:
        subprocess.run(
            [binary, "-C", "-f", str(candidate)],
            check=True, capture_output=True, text=True,
        )
        if not apply:
            return "FRR syntax validation passed; running configuration unchanged."
        if os.geteuid() != 0:
            raise RuntimeError("--apply requires root privileges on the gateway")
        if not config_path.is_file():
            raise RuntimeError(
                f"FRR integrated config not found at {config_path}; refusing to create or replace an unknown daemon layout"
            )
        root = backup_dir or Path("/var/backups/king-frr")
        root.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup = root / f"frr-config-{stamp}.conf"
        original = config_path.read_text(encoding="utf-8")
        original_mode = config_path.stat().st_mode & 0o777
        backup.write_text(original, encoding="utf-8")
        os.chmod(backup, 0o600)
        merged = merge_managed_region(original, config)
        _atomic_write(config_path, merged, original_mode)
        try:
            subprocess.run(
                ["systemctl", "reload", "frr"],
                check=True, capture_output=True, text=True,
            )
            running = subprocess.run(
                [binary, "-c", "show running-config"],
                check=True, capture_output=True, text=True,
            ).stdout
            expected = [
                line.strip() for line in config.splitlines()
                if line.startswith("router bgp ") or line == "router ospf" or line == "router ospf6"
            ]
            missing = [process for process in expected if process not in running]
            if missing:
                raise RuntimeError(
                    "FRR reload returned but requested routing process config is absent: "
                    + ", ".join(missing)
                )
        except Exception as apply_error:
            try:
                _atomic_write(config_path, original, original_mode)
                subprocess.run(
                    ["systemctl", "reload", "frr"],
                    check=True, capture_output=True, text=True,
                )
            except Exception as rollback_error:
                raise RuntimeError(
                    f"FRR apply failed ({apply_error}); config rollback/reload also failed ({rollback_error}); backup: {backup}"
                ) from apply_error
            raise RuntimeError(
                f"FRR apply failed; previous config restored and reload requested. Backup: {backup}. Cause: {apply_error}"
            ) from apply_error
        return (
            f"FRR managed routing config applied and visible in running-config; "
            f"backup: {backup}. Adjacency and traffic still require live verification."
        )
    finally:
        candidate.unlink(missing_ok=True)


def normalized_secret_config(document: dict[str, Any]) -> bool:
    """Return whether the source config contains BFD key material."""
    bfd = document.get("bfd", {})
    return isinstance(bfd, dict) and bool(bfd.get("key_chains"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("config", type=Path, help="operator-owned topology JSON")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--apply", action="store_true",
                        help="apply locally through vtysh/systemd after validation")
    parser.add_argument("--backup-dir", type=Path)
    parser.add_argument("--config-path", type=Path, default=Path("/etc/frr/frr.conf"))
    args = parser.parse_args()
    try:
        document = json.loads(args.config.read_text(encoding="utf-8"))
        config = compile_frr_config(document)
        if args.output:
            args.output.write_text(config, encoding="utf-8")
            os.chmod(args.output, 0o600)
        result = validate_with_vtysh(
            config, apply=args.apply, backup_dir=args.backup_dir,
            config_path=args.config_path,
        )
        print(result)
        if not args.output and normalized_secret_config(document):
            print("FRR configuration contains BFD authentication keys; stdout output is suppressed. Use --output with mode 0600 or --apply.", file=sys.stderr)
        elif not args.output:
            print(config)
        return 0
    except (OSError, json.JSONDecodeError, ConfigError, RuntimeError,
            subprocess.CalledProcessError) as exc:
        print(f"KING-FRR-ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
