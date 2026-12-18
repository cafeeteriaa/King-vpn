import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
NAT = (ROOT / "lib" / "nat_ultra.dart").read_text(encoding="utf-8")
MAIN = (ROOT / "lib" / "main.dart").read_text(encoding="utf-8")
AUTO = (ROOT / "lib" / "auto_scanners.dart").read_text(encoding="utf-8")
TRANSPORT_CAPABILITIES = (ROOT / "lib" / "king_transport_capabilities.dart").read_text(encoding="utf-8")


class DpiStrategyMatrixSourceTests(unittest.TestCase):
    def test_verified_sni_discoveries_expand_the_matrix_without_a_fixed_count_cap(self):
        nip = (ROOT / "lib" / "nip_scan.dart").read_text(encoding="utf-8")
        extras = (ROOT / "lib" / "npv_am_extras.dart").read_text(encoding="utf-8")
        self.assertIn("final List<String> natFrontSnis", nip)
        self.assertIn("bool natRegisterDiscoveredSni(String raw)", nip)
        self.assertIn("_natFrontSniKeys.add(value)", nip)
        self.assertIn("natRegisterDiscoveredSni(value)", extras)
        self.assertIn("final sniPool = List<String>.of(natFrontSnis);", NAT)
        self.assertIn("final newSniIndexes = <int>[", NAT)
        self.assertIn("var sniPlace = BigInt.one;", NAT)

    def test_unified_config_forgery_engine_exposes_round_trip_and_status_matrix(self):
        engine_start = NAT.index("class KingConfigForgeryEngine")
        engine_end = NAT.index("/// DPI capability assessment", engine_start)
        engine = NAT[engine_start:engine_end]
        for feature in (
            "config_round_trip", "sni_host_preservation",
            "tls_fingerprint_validation", "alpn_serialization",
            "ech_preservation", "ip_range_pool", "reality_parameters",
            "fragment_preservation", "header_preservation",
            "transport_compatibility", "protocol_compatibility",
            "traffic_transformation_profiles",
        ):
            self.assertIn("'" + feature + "'", engine)
        for status in ("SUPPORTED", "APPLIED", "VERIFIED",
                       "UNSUPPORTED", "INVALID", "NOT_APPLIED"):
            self.assertIn("'" + status + "'", engine)
        self.assertIn("static String? roundTrip(String config)", engine)
        self.assertIn("KingXrayConfigCompatibilityEngine.isCompatible(config)", engine)
        self.assertIn("jsonEncode(_canonical(decoded))", engine)

    def test_forgery_status_engine_distinguishes_transport_unsupported_features(self):
        engine_start = NAT.index("class KingConfigForgeryEngine")
        engine_end = NAT.index("/// DPI capability assessment", engine_start)
        engine = NAT[engine_start:engine_end]
        self.assertIn("final tlsFeatures = <String>{", engine)
        self.assertIn("if (security != 'tls') {", engine)
        self.assertIn("unsupportedForConfig.addAll(tlsFeatures);", engine)
        self.assertIn("unsupportedForConfig.removeAll(<String>{", engine)
        self.assertIn("unsupportedForConfig.add('websocket_host_path');", engine)
        self.assertIn("statuses[feature] = 'UNSUPPORTED';", engine)

    def test_config_forgery_engine_is_the_live_nat_config_pipeline(self):
        start = NAT.index("String _natCfgRaw")
        end = NAT.index("// V13/V16: automatically apply SNI swap", start)
        cfg = NAT[start:end]
        self.assertIn("KingTrafficTransformationEngine.applyRuntimeProfile(cfg, s, v)", cfg)
        engine_start = NAT.index("class KingConfigForgeryEngine")
        engine_end = NAT.index("/// DPI capability assessment", engine_start)
        engine = NAT[engine_start:engine_end]
        self.assertIn("KingFragmentEngine.apply(value, server, variant)", engine)
        self.assertIn("KingTrafficTransformationEngine.apply(", engine)
        self.assertIn("KingXrayConfigCompatibilityEngine.isCompatible(transformed)", engine)
        self.assertIn(": config;", engine)

    def test_strategy_code_space_covers_generated_indices(self):
        code_base_match = re.search(r"const int _natCodeBase = (1 << 52);", NAT)
        self.assertIsNotNone(code_base_match)
        code_base = 1 << 52
        self.assertGreater(code_base, 501000)

    def test_mux_and_fragment_noise_are_not_globally_disabled(self):
        self.assertNotIn("if (x.mux) return false;", NAT)
        self.assertNotIn("if (x.noise) return false;", NAT)
        applicability = NAT[NAT.index("List<String> _natApplicableComponents"):NAT.index("bool _natChangesAddr")]
        self.assertIn("add(x.noise && x.frag != null && f.sec, 'fragment_noise')", applicability)
        self.assertIn("add(x.echConfigList != null && f.sec && !f.reality && !f.isIp,", applicability)
        self.assertIn("tls['echConfigList'] = x.echConfigList", NAT)
        self.assertIn("tls['minVersion'] = '1.3'", NAT)
        self.assertNotIn("tls['allowInsecure'] = true", NAT)
        self.assertIn("String _natSmartSni(", NAT)
        self.assertIn("tls['verifyPeerCertByName']", NAT)
        self.assertIn("verifyHost.contains('.')", NAT)
        self.assertIn("if (!s.tls || s.reality) return cfg;", NAT)
        self.assertIn("final validDnsName =", NAT)
        self.assertIn("tls['verifyPeerCertByName'] = expectedName;", NAT)
        self.assertIn("tls.remove('allowInsecure')", NAT)
        self.assertIn("tls['serverName'] = 'cdnjs.cloudflare.com';", NAT)
        self.assertIn("const int _natGenVer = 10;", NAT)
        self.assertIn("natVarNormal.removeWhere((k, v) => v >= _natBaseCount);", NAT)
        self.assertGreater(NAT.index("for (final echDns"), NAT.index("for (final g in rest)"))
        self.assertIn("int? mss,", NAT)
        self.assertIn("mss: mss,", NAT)
        self.assertIn("tcpMaxSeg", NAT)


    def test_mux_and_tcp_socket_transforms_are_protocol_compatible(self):
        facts = NAT[NAT.index("class _NatFacts"):NAT.index("const Set<String> _natRetiredNames")]
        self.assertIn("muxProtocol = s.link.toLowerCase().startsWith('vless://')", facts)
        self.assertIn("s.link.toLowerCase().startsWith('vmess://')", facts)
        self.assertIn("tcpTransport = const {", facts)
        self.assertIn("workerHost", facts)
        self.assertIn("httpHeaderTransport", facts)
        self.assertNotIn("'domainsocket'", facts)
        self.assertIn("add(x.mux && f.muxProtocol && !f.workerHost, 'mux')", NAT)
        self.assertIn("add(x.tfo && f.tcpTransport, 'tcp_fast_open')", NAT)
        self.assertIn("add(x.nodelay && f.tcpTransport, 'tcp_no_delay')", NAT)
        self.assertIn("add(x.mss != null && f.tcpTransport, 'tcp_max_segment')", NAT)
        mux = NAT[NAT.index("String _natMux("):NAT.index("// V7-DNS:", NAT.index("String _natMux("))]
        self.assertIn("if (!const {'vless', 'vmess'}.contains(o['protocol'])) return cfg;", mux)
        self.assertIn("mux_protocol_unsupported", NAT)
        self.assertIn("tcp_socket_options_require_tcp_transport", NAT)

    def test_doh_transformation_preserves_existing_custom_resolvers(self):
        start = NAT.index("String _natDns(")
        end = NAT.index("String _natSock(", start)
        dns = NAT[start:end]
        self.assertIn("final existing = d['servers'];", dns)
        self.assertIn("if (existing is List)", dns)
        self.assertIn("for (final resolver in existing)", dns)
        self.assertIn("add(resolver);", dns)

    def test_no_detached_legacy_xray_compatibility_tail_remains(self):
        self.assertNotIn("}).hasMatch(value)) {", NAT)
        self.assertIn("final spiderX = reality['spiderX'];", NAT)
        self.assertIn("spiderX.contains('\\r')", NAT)
        self.assertIn("spiderX.contains('\\n')", NAT)

    def test_xray_dpi_pipeline_declarations_are_unique(self):
        for declaration in (
            "class KingXrayConfigCompatibilityEngine",
            "class KingDpiIntelligenceEngine",
            "class KingFragmentEngine",
            "class KingTrafficTransformationEngine",
            "class KingNetworkIdentityCamouflageEngine",
            "String _natCfgRaw(",
            "String _natSmartSni(",
        ):
            self.assertEqual(NAT.count(declaration), 1, declaration)

    def test_nat_engine_tail_is_not_duplicated(self):
        for declaration in (
            "int natSafeVariant(int v)",
            "int natVarFor(Server s)",
            "bool natIsHeavy(int v)",
            "Future<void> natDetectOperator()",
            "Future<void> natLoadPersisted()",
            "bool _isCfIp(String host)",
            "bool _isWorkerOutbound(Map o)",
        ):
            self.assertEqual(NAT.count(declaration), 1, declaration)

    def test_automatic_dpi_scanner_completes_inventory_without_global_deadline(self):
        auto = (ROOT / "lib" / "auto_scanners.dart").read_text(encoding="utf-8")
        self.assertNotIn("Duration(minutes: 3)", auto)
        self.assertIn("_autoScanStop || vpnActive() || vpnWanted()", auto)
        self.assertIn("timeout: const Duration(seconds: 4)", auto)
        self.assertIn("...natCommonPorts, ..._natCfPorts", auto)

    def test_automatic_scanner_uses_bounded_parallel_probes(self):
        auto = (ROOT / "lib" / "auto_scanners.dart").read_text(encoding="utf-8")
        self.assertIn("final int _autoScanConcurrency =", auto)
        self.assertIn("(Platform.numberOfProcessors * 8).clamp(32, 256).toInt()", auto)
        self.assertIn("for (var start = 0; start < items.length; start += _autoScanConcurrency)", auto)
        self.assertIn("Future<bool> _autoAny<T>(", auto)
        self.assertIn("return anySucceeded", auto)
        self.assertGreaterEqual(auto.count("shouldStop: cancelled"), 3)

    def test_automatic_scanner_checkpoints_each_verified_result(self):
        auto = (ROOT / "lib" / "auto_scanners.dart").read_text(encoding="utf-8")
        self.assertIn("await goldAddScans(", auto)
        self.assertIn("{'sni': [d]}", auto)
        self.assertIn("{'port': ['$p']}", auto)
        self.assertIn("{'tls': [alpn]}", auto)
        self.assertIn("shouldAbort: () => cancelled(),", auto)
        self.assertNotIn("Commit the three result groups together only after every scan phase completes", auto)

    def test_tls_scanner_does_not_accept_invalid_certificates(self):
        auto = (ROOT / "lib" / "auto_scanners.dart").read_text(encoding="utf-8")
        self.assertNotIn("onBadCertificate:", auto)
        self.assertIn("SecureSocket.secure(raw", auto)

    def test_base_cursor_is_persisted_and_generated_cursor_is_session_local(self):
        self.assertIn("final Map<String, int> _natLadderCursor = {};", NAT)
        self.assertNotIn("'c': _natCursor", NAT)
        self.assertIn("'lc': _natLadderCursor", NAT)
        self.assertNotIn("final cursorMap = j['c'];", NAT)
        self.assertIn("natCursorAdvance(s, generatedTried)", MAIN)
        self.assertIn("_natLadderCursor[cursorKey]", MAIN)
        self.assertIn("Future<void>? _natPersistedLoadFlight;", NAT)
        self.assertIn("return _natPersistedLoadFlight = _natLoadPersistedOnce();", NAT)
        loadStart = NAT.index("Future<void> _natLoadPersistedOnce()")
        loadEnd = NAT.index("Future<void> natIpMemLoad()", loadStart)
        persistedLoad = NAT[loadStart:loadEnd]
        self.assertLess(persistedLoad.index("await goldLoad();"), persistedLoad.index("await plusLoad();"))
        # Generated strategy specs are currently session-local. Do not persist
        # only their cursor: that would skip specs not reconstructed on restart.
        self.assertNotIn("_natMatrixCursorPrefsKey", NAT)
        self.assertNotIn("_natGrowCursor.toString()", NAT)

    def test_ladder_includes_generated_variants_and_has_no_six_try_callers(self):
        self.assertIn(".where((code) => code < _natCodeBase)", MAIN)
        self.assertIn("final generatedCandidates =", MAIN)
        self.assertNotIn("maxTries: 6", MAIN)

    def test_ladder_still_requires_tunnel_traffic_evidence(self):
        self.assertIn("var accepted = false;", MAIN)
        self.assertIn("accepted = socialGate != null", MAIN)
        self.assertIn("await socialGate()", MAIN)
        self.assertIn("natVariantResult(v, true)", MAIN)
        self.assertIn("natVariantResult(v, false)", MAIN)
        ladder = MAIN[MAIN.index("Future<bool> _natLadder(Server s,"):MAIN.index("// FIXSOCIAL2:")]
        self.assertLess(ladder.index("final clock = Stopwatch()..start();"), ladder.index("await _atIpSweep"))
        self.assertIn("if (clock.elapsed >= budget) break;", ladder)
        self.assertIn("if (abort || !wantVpn) {", MAIN)
        self.assertIn("catch (e, stk)", MAIN)
        self.assertIn("await _stopV2();", MAIN)


    def test_only_negotiated_alpn_is_registered_in_the_live_compatibility_matrix(self):
        probe_start = AUTO.index("Future<String?> _autoAlpnOk(")
        probe_end = AUTO.index("Future<bool> _autoPortOk(", probe_start)
        probe = AUTO[probe_start:probe_end]
        self.assertIn("return secure.selectedProtocol;", probe)
        self.assertIn("return selected == alpn;", AUTO)
        self.assertNotIn("return selected != null && selected.isNotEmpty;", AUTO)

        scan_start = AUTO.index("// TLS/ALPN:")
        scan_end = AUTO.index("if (cancelled()) {", scan_start)
        scan = AUTO[scan_start:scan_end]
        self.assertIn("if (ok && !tlsHits.contains(alpn))", scan)
        self.assertIn("natRegisterDiscoveredAlpn(alpn);", scan)
        self.assertLess(scan.index("if (!saved) break;"),
                        scan.index("natRegisterDiscoveredAlpn(alpn);"))

    def test_ladder_success_is_counted_once_by_the_shared_evidence_recorder(self):
        ladder_start = MAIN.index("Future<bool> _natLadder(Server s,")
        ladder_end = MAIN.index("// FIXSOCIAL2:", ladder_start)
        ladder = MAIN[ladder_start:ladder_end]
        self.assertIn("natVariantResult(v, true)", ladder)
        self.assertIn("natVariantResult(v, false)", ladder)
        self.assertNotIn("natWinCount[v] =", ladder)

        recorder_start = NAT.index("void natVariantResult(")
        recorder_end = NAT.index("String _nk(", recorder_start)
        recorder = NAT[recorder_start:recorder_end]
        self.assertIn("counters[variant] = (counters[variant] ?? 0) + 1;", recorder)
        self.assertIn("natSaveSoon();", recorder)



    def test_three_runtime_engines_are_real_and_connected_to_xray_config_path(self):
        for engine in ("class KingDpiIntelligenceEngine", "class KingFragmentEngine",
                       "class KingTrafficTransformationEngine",
                       "class KingNetworkIdentityCamouflageEngine"):
            self.assertIn(engine, NAT)
        start = NAT.index("String _natCfgRaw")
        end = NAT.index("// V13/V16: automatically apply SNI swap", start)
        cfg = NAT[start:end]
        self.assertIn("KingTrafficTransformationEngine.applyRuntimeProfile(cfg, s, v)", cfg)
        engine_start = NAT.index("class KingConfigForgeryEngine")
        engine_end = NAT.index("/// DPI capability assessment", engine_start)
        engine = NAT[engine_start:engine_end]
        apply_start = engine.index("static String applyProfile(")
        apply_end = engine.index("/// Atomically applies explicit", apply_start)
        apply_profile = engine[apply_start:apply_end]
        self.assertNotIn("KingDpiIntelligenceEngine.supports(server, variant)", apply_profile)
        self.assertIn("variant <= 0 || variant >= _natSpecs.length", apply_profile)
        self.assertIn("KingFragmentEngine.apply(value, server, variant)", apply_profile)
        self.assertIn("KingTrafficTransformationEngine.apply(", engine)
        self.assertIn("KingNetworkIdentityCamouflageEngine.applyConfig", engine)
        self.assertIn("_natApplyCompatibleTransform(", engine)
        helper_start = NAT.index("String _natApplyCompatibleTransform(")
        helper_end = NAT.index("/// Unified status", helper_start)
        helper = NAT[helper_start:helper_end]
        self.assertIn("catch (error, stackTrace)", helper)
        self.assertIn("return config;", helper)
        traffic_start = NAT.index("class KingTrafficTransformationEngine")
        traffic_end = NAT.index("class KingNetworkIdentityCamouflageEngine")
        traffic = NAT[traffic_start:traffic_end]
        self.assertIn("_natApplyCompatibleTransform(", traffic)
        self.assertIn("_natDns(value, spec.doh!)", traffic)
        self.assertIn("_natMux(value, spec.muxN)", traffic)
        self.assertIn("_natApplyTlsOptions(value, spec, server: server)", traffic)

    def test_identity_camouflage_never_disables_certificate_validation_or_rewrites_reality(self):
        start = NAT.index("class KingNetworkIdentityCamouflageEngine")
        end = NAT.index("String _natCfgRaw", start)
        engine = NAT[start:end]
        self.assertIn("if (!server.tls || server.reality) return link;", engine)
        self.assertIn("isValidDnsName", engine)
        self.assertIn("_originalCertificateName(server)", engine)
        self.assertIn("tls['verifyPeerCertByName'] = originalName;", engine)
        self.assertIn("tls.remove('allowInsecure')", engine)
        self.assertNotIn("allowInsecure'] = true", engine)
        swap_start = NAT.index("String _natApplySniSwap")
        swap_end = NAT.index("String _natFrag", swap_start)
        swap = NAT[swap_start:swap_end]
        self.assertIn("required Server server", swap)
        self.assertIn("verifyPeerCertByName'] = originalName", swap)
        self.assertIn("certificateName(server)", swap)
        self.assertIn("server.reality", swap)
        self.assertIn("isValidDnsName(disguisedSni)", swap)

    def test_variant_matrix_keeps_independent_components_when_one_is_incompatible(self):
        start = NAT.index("List<String> _natApplicableComponents")
        end = NAT.index("bool _natChangesAddr", start)
        applicability = NAT[start:end]
        self.assertIn("add(x.frag != null && f.sec, 'fragmentation')", applicability)
        self.assertIn("add(x.mux && f.muxProtocol && !f.workerHost, 'mux')", applicability)
        self.assertIn("add(x.doh != null, 'dns_over_https')", applicability)
        self.assertIn("add(x.tfo && f.tcpTransport, 'tcp_fast_open')", applicability)
        self.assertIn("_natApplicableComponents(f, v).isNotEmpty", applicability)
        self.assertNotIn("if (x.mux && !f.muxProtocol) return false;", applicability)
        self.assertNotIn("if (x.other && !f.hasOther) return false;", applicability)

    def test_dpi_inspection_exposes_applicability_reasons_and_real_transformations(self):
        start = NAT.index("class KingDpiIntelligenceEngine")
        end = NAT.index("class KingFragmentEngine", start)
        engine = NAT[start:end]
        for field in ("'applicable': supported", "'name': spec.name",
                      "'transformations': transformations", "'applicableComponents': applicableComponents",
                       "'partiallyApplicable': applicableComponents.isNotEmpty", "'reasons': reasons",
                      "'recent_failures_observed'", "'alternate_endpoint_missing'",
                      "'secure_transport_required'", "'cdn_tls_sni_required'",
                      "'encrypted_client_hello'", "'tcp_max_segment'"):
            self.assertIn(field, engine)
        self.assertIn("static bool supports(Server server, int variant)", engine)
        self.assertIn("return _natAppliesF(_NatFacts(server), variant);", engine)

    def test_cdn_only_transforms_require_cdn_endpoint_identity(self):
        self.assertIn("cdnLike = s.cdn,", NAT)
        self.assertIn("f.cdnLike && f.cdnNet && f.cfPort", NAT)
        self.assertIn("facts.cdnLike && facts.cdnNet && facts.cfPort", NAT)

    def test_primary_proxy_outbound_is_preferred_in_multi_hop_configs(self):
        start = NAT.index("Map? _natProxyOut(Map<String, dynamic> j)")
        end = NAT.index("// V7-FRAG:", start)
        selector = NAT[start:end]
        self.assertIn("firstSupported ??= o;", selector)
        self.assertIn("tag == 'proxy' || tag == 'proxy-out' || tag == 'main-proxy'", selector)
        self.assertIn("return o;", selector)

    def test_base_camouflage_only_fills_absent_certificate_identity(self):
        start = NAT.index("class KingNetworkIdentityCamouflageEngine")
        end = NAT.index("String _natCfgRaw(", start)
        engine = NAT[start:end]
        self.assertIn("if (configured.isEmpty)", engine)
        self.assertNotIn("if (!isValidDnsName(configured))", engine)

    def test_sni_camouflage_preserves_explicit_certificate_identity(self):
        start = NAT.index("String _natApplySniSwap(")
        end = NAT.index("String _natFrag(", start)
        adapter = NAT[start:end]
        self.assertIn("allowedNames.contains(originalName.toLowerCase())", adapter)
        self.assertIn("return cfg;", adapter)
        self.assertIn("tls['verifyPeerCertByName'] = originalName;", adapter)
        self.assertIn("tls.remove('allowInsecure');", adapter)

    def test_fragment_and_transport_adapters_validate_components_independently(self):
        frag = NAT[NAT.index("class KingFragmentEngine"):NAT.index("class KingTrafficTransformationEngine")]
        traffic = NAT[NAT.index("class KingTrafficTransformationEngine"):NAT.index("class KingNetworkIdentityCamouflageEngine")]
        self.assertNotIn("KingDpiIntelligenceEngine.supports(server, variant)", frag)
        self.assertNotIn("KingDpiIntelligenceEngine.supports(server, variant)", traffic)
        self.assertIn("if (spec.frag == null || !_NatFacts(server).sec) return config", frag)
        self.assertIn("_natFrag(", frag)
        self.assertIn("_natMux(", traffic)
        self.assertIn("_NatFacts(server)", traffic)
        self.assertIn("facts.tcpTransport", traffic)
        self.assertIn("_natSock(", traffic)
        self.assertIn("_natApplyTlsOptions(", traffic)

    def test_xray_inbound_port_range_validation_is_supported(self):
        start = NAT.index("class KingXrayConfigCompatibilityEngine")
        end = NAT.index("class KingDpiIntelligenceEngine", start)
        gate = NAT[start:end]
        self.assertIn("static bool _validPortValue(dynamic value)", gate)
        self.assertIn("value.trim().split('-')", gate)
        self.assertIn("invalid_inbound_port:$tag", gate)

    def test_xray_compatibility_gate_checks_routing_and_socket_references(self):
        start = NAT.index("class KingXrayConfigCompatibilityEngine")
        end = NAT.index("class KingDpiIntelligenceEngine", start)
        gate = NAT[start:end]
        for marker in (
            "invalid_routing_domain_strategy",
            "unresolved_balancer_fallback",
            "invalid_routing_balancer_selector",
            "unresolved_routing_inbound",
            "conflicting_routing_targets",
            "missing_routing_target",
            "invalid_socket_boolean",
            "invalid_socket_mark",
            "invalid_socket_tproxy",
            "invalid_mux_enabled",
            "invalid_transport_field",
            "invalid_dns_server_address",
            "invalid_dns_server_port",
            "invalid_dns_server_field",
            "invalid_tls_field",
            "invalid_tls_max_version",
            "invalid_tls_version_range",
            "invalid_tls_alpn",
            "invalid_inbound_listen",
            "invalid_inbound_sniffing_field",
        ):
            self.assertIn(marker, gate)

    def test_http2_only_alpn_is_blocked_for_upgrade_transports(self):
        facts_start = NAT.index("class _NatFacts")
        facts_end = NAT.index("const Set<String> _natRetiredNames", facts_start)
        facts = NAT[facts_start:facts_end]
        self.assertIn("httpUpgrade", facts)
        self.assertIn("httpUpgrade = s.net.toLowerCase() == 'httpupgrade'", facts)
        gate_start = NAT.index("bool _natAppliesF")
        gate_end = NAT.index("bool _natChangesAddr", gate_start)
        gate = NAT[gate_start:gate_end]
        self.assertIn("x.alpn == 'h2' && (f.ws || f.httpUpgrade)", NAT[NAT.index("List<String> _natApplicableComponents"):NAT.index("bool _natChangesAddr")])
        self.assertIn("bool _natAppliesF(_NatFacts f, int v) =>", gate)
        self.assertIn("_natApplicableComponents(f, v).isNotEmpty", gate)
        self.assertIn("alpn_h2_incompatible_with_upgrade_transport", NAT)

    def test_httpupgrade_receives_host_and_path_camouflage(self):
        start = NAT.index("class KingNetworkIdentityCamouflageEngine")
        end = NAT.index("static String applyConfig", start)
        identity = NAT[start:end]
        self.assertEqual(
            identity.count("const {'ws', 'httpupgrade', 'xhttp', 'splithttp'}.contains(transport)"),
            2,
        )
        self.assertIn("_natSetParam(result, 'host', explicitHost)", identity)
        self.assertIn("_natSetParam(result, 'path', spec.path!)", identity)

    def test_proxy_chain_composition_preserves_existing_dialer_routes(self):
        start = NAT.index("String? natChainCfg(")
        end = NAT.index("Map? _natProxyOut(", start)
        chain = NAT[start:end]
        self.assertIn("exitStream is! Map", chain)
        self.assertIn("relayStream is! Map", chain)
        self.assertIn("exitSockopt is! Map", chain)
        self.assertIn("relaySockopt is! Map", chain)
        self.assertIn("exitDialer.isNotEmpty || relayDialer.isNotEmpty", chain)
        self.assertIn("reject the composition", chain)
        self.assertIn("while (usedTags.contains(relayHopTag))", chain)
        self.assertIn("relayHopTag = 'relay-hop-$relayHopSuffix';", chain)
        self.assertIn("so['dialerProxy'] = relayHopTag;", chain)

    def test_fragment_transform_composes_and_preserves_existing_dialer_proxy_chain(self):
        start = NAT.index("String _natFrag(")
        end = NAT.index("String _natMux(", start)
        fragment = NAT[start:end]
        self.assertIn("final existingSockopt = st['sockopt'];", fragment)
        self.assertIn("existingSockopt is! Map", fragment)
        self.assertIn("(so['dialerProxy'] ?? '').toString().trim()", fragment)
        self.assertIn("usedTags.contains(existingDialer)", fragment)
        self.assertIn("outboundTags.length != usedTags.length", fragment)
        self.assertIn("'streamSettings': <String, dynamic>{", fragment)
        self.assertIn("'sockopt': <String, dynamic>{'dialerProxy': existingDialer}", fragment)
        self.assertIn("so['dialerProxy'] = fragmentTag;", fragment)
        self.assertIn("selected-proxy -> fragment-out -> original-dialer", fragment)

    def test_fragment_validation_matches_xray_2699_freedom_parser(self):
        start = NAT.index("class KingXrayConfigCompatibilityEngine")
        end = NAT.index("class KingDpiIntelligenceEngine", start)
        gate = NAT[start:end]
        self.assertIn("packets.isEmpty || packets == 'tlshello'", gate)
        self.assertIn("_validOrderedRangeString(packets, minimum: 1)", gate)
        self.assertIn("_validOrderedRangeString(packet, minimum: 1)", gate)
        self.assertIn("Xray's Int32Range treats an empty string as zero", gate)
        self.assertIn("base64Url.decode", gate)
        self.assertIn("applyTo.toLowerCase()", gate)
        self.assertIn("outboundSettings['noise'] != null", gate)
        self.assertIn("_validInt32Range(fragment['maxSplit'], minimum: 0)", gate)

    def test_ech_dns_lookup_name_is_available_before_xray_apply_ech(self):
        start = NAT.index("String _natEnsureEchLookupName")
        end = NAT.index("class KingNetworkIdentityCamouflageEngine", start)
        helper = NAT[start:end]
        self.assertIn("certificateName(server)", helper)
        self.assertIn("tls['serverName'] = originalName;", helper)
        traffic_start = NAT.index("class KingTrafficTransformationEngine")
        traffic_end = NAT.index("String _natEnsureEchLookupName")
        traffic = NAT[traffic_start:traffic_end]
        self.assertIn("_natEnsureEchLookupName(value, server)", traffic)
        gate_start = NAT.index("class KingXrayConfigCompatibilityEngine")
        gate_end = NAT.index("class KingDpiIntelligenceEngine", gate_start)
        gate = NAT[gate_start:gate_end]
        self.assertIn("_validEchConfigList(ech, tls)", gate)
        self.assertIn("dnsServer.startsWith('h2c://')", gate)
        self.assertIn("dnsServer.startsWith('udp://')", gate)

    def test_final_vpn_config_pipeline_rolls_back_only_generated_changes(self):
        start = MAIN.index("String _reliableVpnCfg(String cfg)")
        end = MAIN.index("// completes when the VPN tunnel reports CONNECTED", start)
        pipeline = MAIN[start:end]
        self.assertIn("var safeBaseConfig = cfg;", pipeline)
        rollback_snapshot = pipeline.rindex("safeBaseConfig = cfg;")
        self.assertLess(pipeline.index("cfg = withIranRouting(cfg);"), rollback_snapshot)
        self.assertLess(pipeline.index("cfg = withNpvAmCore(cfg);"), rollback_snapshot)
        self.assertIn("KingXrayConfigCompatibilityEngine.inspect(output)", pipeline)
        self.assertIn("return safeBaseConfig;", pipeline)
        self.assertIn("CFG compatibility rejected generated config", pipeline)

    def test_config_forgery_engine_reports_only_grounded_structural_evidence(self):
        start = NAT.index("class KingConfigForgeryEngine")
        end = NAT.index("class KingDpiIntelligenceEngine", start)
        engine = NAT[start:end]
        self.assertIn("_tlsFingerprintProfiles", engine)
        self.assertIn("invalid_tls_fingerprint_profile", engine)
        self.assertIn("'traffic_transformation_profiles': fragmentApplied ||", engine)
        self.assertIn("'protocol_compatibility': proxy != null &&", engine)
        self.assertIn("'header_preservation': roundTripped != null && headers is Map", engine)
        self.assertIn("'verification_scope': 'structural_only'", engine)
        self.assertIn("'runtime_traffic_verified': false", engine)
        self.assertIn("KingXrayConfigCompatibilityEngine.isCompatible(transformed)", engine)

    def test_config_forgery_engine_supports_paginated_unbounded_cidr_and_domain_pools(self):
        start = NAT.index("class KingConfigForgeryEngine")
        end = NAT.index("/// DPI capability assessment", start)
        engine = NAT[start:end]
        self.assertIn("static List<String>? _expandIpCidr(", engine)
        self.assertIn("BigInt? offset", engine)
        self.assertIn("offset ?? BigInt.zero", engine)
        self.assertIn("int limit = 4096", engine)
        self.assertIn("final pageStart = first + startOffset", engine)
        self.assertNotIn("count > BigInt.from(4096)", engine)
        self.assertIn("List<String>? domainPool", engine)
        self.assertIn("offset: ipRangeOffset", engine)
        self.assertIn("limit: ipRangePageSize", engine)

    def test_reality_forgery_validates_identity_material_without_dropping_unknown_fields(self):
        start = NAT.index("class KingConfigForgeryEngine")
        end = NAT.index("class KingDpiIntelligenceEngine", start)
        engine = NAT[start:end]
        self.assertIn("base64.decode(base64.normalize(normalized)).length != 32", engine)
        self.assertIn("invalid_reality_fingerprint:$tag", NAT)
        self.assertIn("invalid_reality_spider_x:$tag", NAT)
        self.assertIn("current[entry.key] = value;", engine)
        self.assertIn("!_tlsFingerprintProfiles.contains(value.toLowerCase())", engine)

    def test_tls_forgery_matches_xray_certificate_pin_and_ech_schema(self):
        compatibility = NAT[NAT.index("class KingXrayConfigCompatibilityEngine"):NAT.index("class KingConfigForgeryEngine")]
        engine = NAT[NAT.index("class KingConfigForgeryEngine"):NAT.index("class KingDpiIntelligenceEngine")]
        self.assertIn("_validPinnedPeerCertSha256", compatibility)
        self.assertIn("pinnedPeerCertSha256", compatibility)
        self.assertIn("_validTlsCertificates", compatibility)
        self.assertIn("'certificateFile'", compatibility)
        self.assertIn("'useSystemCA'", engine)
        self.assertIn("_legacyPinsToHex", engine)
        self.assertIn("tls['minVersion'] = '1.3'", engine)
        self.assertIn("KingXrayConfigCompatibilityEngine._validTlsCertificates(value)", engine)
        self.assertIn("verifyPeerCertByName", engine)

    def test_config_forgery_engine_has_guarded_tls_certificate_overrides(self):
        start = NAT.index("class KingConfigForgeryEngine")
        end = NAT.index("class KingDpiIntelligenceEngine", start)
        engine = NAT[start:end]
        self.assertIn("Map<String, dynamic>? tlsOptions", engine)
        self.assertIn("'verifyPeerCertByName'", engine)
        self.assertIn("'pinnedPeerCertificateChainSha256'", engine)
        self.assertIn("if (tlsOptions['allowInsecure'] == true) return config;", engine)
        self.assertIn("KingXrayConfigCompatibilityEngine.isCompatible(output) ? output : config", engine)

    def test_config_forgery_engine_uses_xray_http_host_list_and_grpc_service_name(self):
        start = NAT.index("class KingConfigForgeryEngine")
        end = NAT.index("class KingDpiIntelligenceEngine", start)
        engine = NAT[start:end]
        self.assertIn("if (network == 'http')", engine)
        self.assertIn("final mergedHosts = existingHosts is List", engine)
        self.assertIn("transport['host'] = mergedHosts;", engine)
        self.assertIn("String? serviceName", engine)
        self.assertIn("grpc['serviceName'] = serviceName;", engine)
        self.assertIn("serviceName.contains('\\r')", engine)

    def test_config_forgery_engine_preserves_custom_dns_and_ws_host_case(self):
        start = NAT.index("class KingConfigForgeryEngine")
        end = NAT.index("/// DPI capability assessment", start)
        engine = NAT[start:end]
        self.assertIn("final existingDns = decoded['dns'];", engine)
        self.assertIn("final mergedServers = <dynamic>[];", engine)
        self.assertIn("key.toLowerCase() == 'host'", engine)
        self.assertIn("merged[hostKey] = host;", engine)

    def test_header_transform_rejects_injection_and_merges_names_case_insensitively(self):
        start = NAT.index("class KingConfigForgeryEngine")
        end = NAT.index("class KingDpiIntelligenceEngine", start)
        engine = NAT[start:end]
        self.assertIn("entry.key.length > 128", engine)
        self.assertIn("RegExp(r", engine)
        self.assertIn("entry.value.length > 8192", engine)
        self.assertIn("entry.value.runes.any", engine)
        self.assertIn("path.runes.any", engine)
        self.assertIn("key.toLowerCase() == entry.key.toLowerCase()", engine)
        self.assertIn("merged[existingKey ?? entry.key] = entry.value", engine)

    def test_config_forgery_engine_has_atomic_endpoint_and_transport_override_pipeline(self):
        start = NAT.index("class KingConfigForgeryEngine")
        end = NAT.index("class KingDpiIntelligenceEngine", start)
        engine = NAT[start:end]
        self.assertIn("static String applyConfiguration(", engine)
        self.assertIn("final endpointKey = settings['vnext'] is List ? 'vnext' : 'servers'", engine)
        self.assertIn("static List<String>? _expandIpCidr(", engine)
        self.assertIn("BigInt? offset", engine)
        self.assertIn("offset ?? BigInt.zero", engine)
        self.assertIn("int limit = 4096", engine)
        self.assertNotIn("count > BigInt.from(4096)", engine)
        self.assertIn("if (ipPool.isEmpty) return config", engine)
        self.assertNotIn("ipPool.length > 4096", engine)
        self.assertNotIn("domainPool.length > 4096", engine)
        self.assertIn("List<String>? domainPool", engine)
        self.assertIn("offset: ipRangeOffset", engine)
        self.assertIn("limit: ipRangePageSize", engine)
        self.assertIn("InternetAddress.tryParse(value)", engine)
        self.assertIn("KingXrayConfigCompatibilityEngine.isCompatible(output) ? output : config", engine)
        self.assertIn("'ip_range_pool': endpoints is List && endpoints.length > 1", engine)
        self.assertIn("'port_configuration': endpointPort != null", engine)
        self.assertIn("'tls_fingerprint_forgery': effectiveFingerprint is String &&", engine)
        self.assertIn("effectiveFingerprint.toLowerCase()", engine)

    def test_config_forgery_engine_uses_precise_feature_evidence(self):
        start = NAT.index("static Map<String, Object?> inspect(", NAT.index("class KingConfigForgeryEngine"))
        end = NAT.index("/// DPI capability assessment", start)
        inspect = NAT[start:end]
        self.assertIn("key.toString().toLowerCase() == 'host'", inspect)
        self.assertIn("tls.containsKey('pinnedPeerCertSha256')", inspect)
        self.assertIn("'dpi_compatibility': issues.isEmpty &&", inspect)

    def test_config_forgery_engine_keeps_lazy_cidr_expansion_uncapped(self):
        start = NAT.index("static Iterable<String> expandIpRange(")
        end = NAT.index("static List<String>? _expandIpCidr(", start)
        lazy_api = NAT[start:end]
        self.assertIn("sync*", lazy_api)
        self.assertIn("yield InternetAddress.fromRawAddress", lazy_api)
        self.assertNotIn("4096", lazy_api)

    def test_config_forgery_engine_supports_explicit_dns_substitution(self):
        start = NAT.index("static String applyConfiguration(")
        end = NAT.index("static Map<String, Object?> inspect(", start)
        engine = NAT[start:end]
        self.assertIn("bool replaceDnsServers = false", engine)
        self.assertIn("!replaceDnsServers && existingServers is List", engine)
        self.assertIn("decoded['dns'] = mergedDns", engine)

    def test_config_forgery_engine_serializes_fragment_noise_at_settings_level(self):
        start = NAT.index("static String applyConfiguration(")
        end = NAT.index("static Map<String, Object?> inspect(", start)
        engine = NAT[start:end]
        self.assertIn("final fragmentConfig = Map<String, dynamic>.from(fragment);", engine)
        self.assertIn("fragmentConfig.remove('noises')", engine)
        self.assertIn("fragmentSettings['noises'] = noises", engine)
        self.assertIn("KingXrayConfigCompatibilityEngine._validFragmentNoise(noises)", engine)
        self.assertNotIn("'noise', 'noises'", engine)

    def test_config_forgery_engine_preserves_secondary_endpoint_pool_entries(self):
        start = NAT.index("static String applyConfiguration(")
        end = NAT.index("static Map<String, Object?> inspect(", start)
        engine = NAT[start:end]
        self.assertIn("final retainedEndpoints = endpoints is List", engine)
        self.assertIn("...retainedEndpoints", engine)
        self.assertIn("KingXrayConfigCompatibilityEngine._legacyPinsToHex(", engine)
        self.assertIn("Uint8List.fromList(raw)", NAT)


    def test_dpi_matrix_has_no_automatic_lockout_or_fixed_winner_cap(self):
        start = NAT.index("bool _natAppliesF(")
        end = NAT.index("bool _natChangesAddr(", start)
        applicability = NAT[start:end]
        self.assertNotIn("natVariantCooling(v)", applicability)
        self.assertNotIn("natRetired(v)", applicability)
        self.assertIn("natDisabled.contains(v)", NAT[NAT.index("List<String> _natApplicableComponents"):NAT.index("bool _natChangesAddr")])  # explicit owner opt-out only

        rank_start = NAT.index("List<int> _natGenRanked()")
        rank_end = NAT.index("// TOPWIN:", rank_start)
        ranking = NAT[rank_start:rank_end]
        self.assertNotIn("_natGenLastSortAt", ranking)
        self.assertNotIn("Duration(seconds: 30)", ranking)

        winners_start = NAT.index("List<int> _natTopWinners(")
        winners_end = NAT.index("final Map<String, int> _natCursor", winners_start)
        winners = NAT[winners_start:winners_end]
        self.assertIn("[for (final r in rows) r.key]", winners)
        self.assertNotIn("rows.take(30)", winners)

    def test_xray_fragmentation_inventory_matches_pinned_runtime_source(self):
        self.assertIn("KingTransportState.implemented,'Runtime path: KingFragmentEngine", TRANSPORT_CAPABILITIES)
        self.assertIn("Xray freedom.FragmentWriter", TRANSPORT_CAPABILITIES)
        self.assertIn("KingTransportState.implemented,'Fragment helper allocates collision-free", TRANSPORT_CAPABILITIES)
        self.assertIn("KingTransportState.unsupported,'Not conflated with TLS record fragmentation or tcpMaxSeg", TRANSPORT_CAPABILITIES)
        self.assertIn("KingFragmentEngine.apply(value, server, variant)", NAT)
        self.assertIn("'protocol': 'freedom'", NAT)
        self.assertIn("'fragment': {", NAT)

    def test_dpi_variants_have_no_automatic_failure_cooldown(self):
        self.assertNotIn("_variantCooldown", NAT)
        self.assertNotIn("_varcbCooldown", NAT)
        self.assertNotIn("natVariantCooling(", NAT)
        self.assertNotIn("VARCB:", NAT)
        self.assertIn("natDisabled.contains(v)", NAT[
            NAT.index("List<String> _natApplicableComponents"):
            NAT.index("bool _natChangesAddr")
        ])

    def test_dpi_generated_matrix_remains_resumable_without_global_variant_cap(self):
        start = NAT.index("int natGrow(int n)")
        end = NAT.index("List<String>? _natNamesC", start)
        generator = NAT[start:end]
        self.assertIn("while (added < n && _natGrowCursor < total)", generator)
        self.assertIn("_natGrowCursor += BigInt.one", generator)
        self.assertIn("_natGrowTotal != total", generator)
        self.assertIn("_natGrowStride <= BigInt.zero", generator)
        self.assertIn("final stride = _natGrowStride", generator)
        self.assertIn("final cleanByKey = <String, dynamic>{}", generator)
        self.assertIn("for (final entry in <CleanIp>[", generator)
        self.assertIn("...cleanIps,", generator)
        self.assertIn("..._natDiscoveredCleanIps.values,", generator)
        self.assertIn("final cleanPoolKey = cleanPool", generator)
        self.assertIn("cleanPoolKey.length + 1", generator)
        self.assertIn("fragCount + 1", generator)
        self.assertIn("fps.length + 1", generator)
        self.assertIn("fragIndex == 0 ? null : fragIndex - 1", generator)
        self.assertIn("fpIndex == 0 ? null : fps[fpIndex - 1]", generator)
        self.assertNotIn("take(1000)", generator)
        self.assertNotIn("maxVariants", generator)

    def test_generated_clean_ip_variants_pin_discovery_identity(self):
        # A generated variant must continue to target the exact verified IP:port
        # pair it was built from, even after the live discovery pool is reordered.
        self.assertIn("final String? cleanIp;", NAT)
        self.assertIn("final int? cleanPort;", NAT)
        self.assertIn("final cleanPool = <dynamic>[", NAT)
        self.assertIn("final cleanKeys = cleanByKey.keys.toList()..sort();", NAT)
        self.assertIn("cleanIp: cleanIndex == 0 ? null : cleanPool[cleanIndex - 1].ip", NAT)
        self.assertIn("cleanPort: cleanIndex == 0 ? null : cleanPool[cleanIndex - 1].port", NAT)
        self.assertIn("if (x.cleanIp != null) return x.cleanIp!;", NAT)
        self.assertIn("if (x.cleanIp == null)", NAT)
        self.assertIn("final pinnedCleanIpIsCurrent = x.cleanIp == null ||", NAT)
        self.assertIn("if (x.clean && pinnedCleanIpIsCurrent &&", NAT)
        self.assertIn("final cleanIpStillVerified = x.cleanIp == null ||", NAT)
        cleanVerifierStart = NAT.index("bool _natIsCleanIpVerified")
        cleanVerifierEnd = NAT.index("bool natRegisterDiscoveredDns", cleanVerifierStart)
        cleanVerifier = NAT[cleanVerifierStart:cleanVerifierEnd]
        self.assertIn("candidate.ip == parsed.address && candidate.port == port", cleanVerifier)
        self.assertIn("cleanIps.any((candidate)", cleanVerifier)
        self.assertIn("clean_cdn_ip_no_longer_verified", NAT)
        self.assertIn("BigInt _natGrowOffset = BigInt.zero;", NAT)
        self.assertIn("final newCleanIndexes = <int>[", NAT)
        self.assertIn("final newDnsIndexes = <int>[", NAT)
        self.assertIn("_natQueueDiscovery(_natMk(", NAT)
        queueStart = NAT.index("void _natQueueDiscovery(_NatSpec spec)")
        queueEnd = NAT.index("int natGrow(int n)", queueStart)
        self.assertIn("_natGrowPendingDiscoverySpecs.add(spec)", NAT[queueStart:queueEnd])
        self.assertIn("_natGrowPendingDiscoverySpecs.removeWhere((spec) =>", NAT)
        self.assertIn("for (final index in newCleanIndexes)", NAT)
        self.assertIn("for (final index in newDnsIndexes)", NAT)
        self.assertIn("for (final index in newPortIndexes)", NAT)
        self.assertIn("for (final index in newSniIndexes)", NAT)
        self.assertIn("_natGrowPendingDiscoverySpecs[_natGrowPendingDiscoveryCursor++]", NAT)
        self.assertIn("_natGrowPendingDiscoverySpecs.removeRange(0, _natGrowPendingDiscoveryCursor)", NAT)
        self.assertNotIn("_natGrowPendingDiscoverySpecs.removeAt(0)", NAT)
        self.assertIn("..addAll(cleanKeys)", NAT)
        self.assertIn("..addAll(dnsPool)", NAT)
        self.assertIn(".retainAll(cleanKeys)", NAT)
        self.assertIn(".retainAll(dnsPool)", NAT)
        self.assertIn("_natGrowCursor = total", NAT)
        generatorStart = NAT.index("int natGrow(int n)")
        generatorEnd = NAT.index("List<String>? _natNamesC", generatorStart)
        generator = NAT[generatorStart:generatorEnd]
        self.assertIn("if (_natGrowCursor >= total) _natGrowCursor = total;", generator)
        self.assertIn("(_natGrowCursor + _natGrowOffset) * stride", generator)
        self.assertIn("modInverse(stride, total)", NAT)
        self.assertIn("${x.cleanIdx}|${x.cleanIp}|${x.cleanPort}|", NAT)
    def test_dns_query_strategy_is_a_resumable_dpi_matrix_dimension(self):
        start = NAT.index("int natGrow(int n)")
        end = NAT.index("List<String>? _natNamesC", start)
        generator = NAT[start:end]
        self.assertIn("const dnsQueryStrategies = <String?>[null, 'UseIP', 'UseIPv4', 'UseIPv6']", generator)
        self.assertIn("dnsQueryStrategies.length", generator)
        self.assertLess(generator.index("const dnsQueryStrategies"), generator.index("final domainKey"))
        self.assertIn("queryStrategy: dnsQueryStrategies[dnsQueryStrategyIndex]", generator)
        self.assertIn("trafficProfiles.length", generator)
        self.assertIn("trafficProfile: trafficProfiles[trafficProfileIndex]", generator)
        dims_start = NAT.index("List<String> _natDims(")
        dims_end = NAT.index("List<int> _natGenRanked()", dims_start)
        self.assertIn("dns-query=${x.queryStrategy}", NAT[dims_start:dims_end])

    def test_complete_config_and_traffic_profile_reaches_runtime_pipeline(self):
        start = NAT.index("KingConfigTransformationProfile _natRuntimeTransformationProfile(")
        end = NAT.index("String _natApplyRuntimeTransformationProfile(", start)
        profile = NAT[start:end]
        dpi_start = NAT.index("class KingDpiIntelligenceEngine")
        dpi_end = NAT.index("class KingFragmentEngine", dpi_start)
        dpi = NAT[dpi_start:dpi_end]
        self.assertIn("Server server", profile)
        self.assertIn("server.reality", profile)
        self.assertIn("'publicKey': spec.pbk", profile)
        self.assertIn("'shortId': spec.sid", profile)
        self.assertIn("'spiderX': spec.spx", profile)
        self.assertIn("'fingerprint': spec.realityFp ?? spec.fp", profile)
        self.assertIn("transportProfile: spec.network", profile)
        self.assertIn("trafficProfile: spec.trafficProfile", profile)
        self.assertIn("dnsQueryStrategy: spec.queryStrategy", profile)
        self.assertIn("if (spec.queryStrategy != null) transformations.add('dns_query_strategy')", dpi)
        self.assertIn("if (spec.trafficProfile != null) transformations.add('traffic_profile')", dpi)
        self.assertIn("fragmentLength: fragment?[0]", profile)
        self.assertIn("fragmentInterval: fragment?[1]", profile)
        self.assertIn("fragmentPackets: fragment?[2]", profile)

        adapter_start = NAT.index("String _natApplyRuntimeTransformationProfile(")
        adapter_end = NAT.index("String _natCfgRaw(", adapter_start)
        adapter = NAT[adapter_start:adapter_end]
        self.assertIn("KingConfigProfileTransformationEngine.apply(", adapter)
        self.assertIn("componentGroups", adapter)
        self.assertIn("<String>['fingerprint']", adapter)
        self.assertIn("<String>['alpn']", adapter)
        self.assertIn("<String>['echConfigList']", adapter)
        self.assertIn(
            "'sni', 'sniMode', 'host', 'headers',", adapter)
        self.assertIn("'cdnEndpointAddress', 'cdnEndpointPort',", adapter)
        self.assertIn("<String>['dnsQueryStrategy']", adapter)
        self.assertIn("<String>['trafficProfile']", adapter)
        self.assertIn("KingTransportCapability('dns_query_strategy'", TRANSPORT_CAPABILITIES)
        self.assertIn("componentProfile.requestedKeys.isEmpty", adapter)
        self.assertIn("KingXrayConfigCompatibilityEngine.isCompatible(encodedCandidate)", adapter)
        self.assertNotIn("KingDpiIntelligenceEngine.supports(server, variant)", adapter)
        self.assertIn("Run each config family as its own transaction", adapter)
        self.assertIn("A component family is an isolated transaction", adapter)
        self.assertIn("Preserve the last known-good config for this family only", adapter)
        self.assertIn("logError(error, stackTrace)", adapter)

        pipeline_start = NAT.index("String _natCfgRaw(")
        pipeline_end = NAT.index("// V13/V16:", pipeline_start)
        pipeline = NAT[pipeline_start:pipeline_end]
        self.assertIn("KingTrafficTransformationEngine.applyRuntimeProfile(cfg, s, v)", pipeline)
        self.assertIn("KingConfigForgeryEngine.applyProfile(config, server, variant)", NAT)
        self.assertIn("_natApplyRuntimeTransformationProfile(adapted, server, variant)", NAT)


    def test_newly_discovered_sni_enters_matrix_and_product_covers_cross_dimensions(self):
        start = NAT.index("int natGrow(int n)")
        end = NAT.index("List<String>? _natNamesC", start)
        generator = NAT[start:end]
        self.assertIn("for (final index in newSniIndexes)", generator)
        self.assertIn("_natQueueDiscovery(_natMk(sniSwap: index))", generator)
        # Cross-dimension combinations are generated lazily by the Cartesian
        # product, not eagerly materialized in a discovery burst.
        self.assertNotIn("_natMk(sniSwap: index, frag:", generator)
        self.assertNotIn("_natMk(sniSwap: index, fp:", generator)
        self.assertNotIn("_natMk(sniSwap: index, alpn:", generator)
        self.assertNotIn("_natMk(sniSwap: index, doh:", generator)
        self.assertIn("fragCount + 1", generator)
        self.assertIn("fps.length + 1", generator)
        self.assertIn("alpns.length", generator)
        self.assertIn("cleanPoolKey.length + 1", generator)
        self.assertIn("dnsPool.length + 1", generator)
        self.assertIn("sniCount + 1", generator)
        self.assertIn("final newSniIndexes = <int>[", generator)
        self.assertIn("_natGrowKnownSniKeys", generator)
        self.assertIn("..retainAll(sniKeys)", generator)
        self.assertIn("..addAll(sniKeys)", generator)

    def test_discovery_queue_growth_is_linear_not_pairwise_cartesian(self):
        start = NAT.index("int natGrow(int n)")
        end = NAT.index("List<String>? _natNamesC", start)
        generator = NAT[start:end]
        domain_start = NAT.index("if (domainChanged) {", start)
        domain_end = NAT.index("// Include every existing strategy family", domain_start)
        discovery = NAT[domain_start:domain_end]
        self.assertIn("for (final index in newCleanIndexes)", discovery)
        self.assertIn("for (final index in newDnsIndexes)", discovery)
        self.assertIn("for (final index in newPortIndexes)", discovery)
        self.assertIn("for (final index in newSniIndexes)", discovery)
        self.assertNotIn("for (final resolver in dnsPool)", discovery)
        self.assertNotIn("for (var cleanIndex = 0; cleanIndex < cleanPool.length", discovery)
        self.assertIn("var alpnPlace = BigInt.one;", generator)
        self.assertIn("final portPlace = alpnPlace * BigInt.from(radices[10]);", generator)

    def test_dynamic_discovery_queue_and_cartesian_cursor_share_no_repeat_ledger(self):
        start = NAT.index("int natGrow(int n)")
        end = NAT.index("List<String>? _natNamesC", start)
        generator = NAT[start:end]
        self.assertIn("if (!_natGeneratedSignatures.add(signature)) continue;", generator)
        self.assertIn("if (!_natGeneratedSignatures.add(_natSig(spec))) continue;", generator)
        self.assertIn("_natSpecs.add(spec)", generator)
        self.assertIn("_natGrowPendingDiscoverySpecs[_natGrowPendingDiscoveryCursor++]", generator)
        self.assertIn("_natGrowCursor += BigInt.one", generator)
        self.assertIn("while (added < n && _natGrowCursor < total)", generator)
        self.assertIn("void _natQueueDiscovery(_NatSpec spec)", NAT)
        self.assertIn("_natPendingDiscoverySignatures.add(signature)", NAT)
        self.assertIn("_natPendingDiscoverySignatures.remove(signature)", generator)

    def test_successful_tcp_port_observations_expand_and_persist_the_port_axis(self):
        nip = (ROOT / "lib" / "nip_scan.dart").read_text(encoding="utf-8")
        extras = (ROOT / "lib" / "npv_am_extras.dart").read_text(encoding="utf-8")
        self.assertIn("const List<int> _natCfPorts", NAT)
        self.assertIn("final List<int> _natStrategyPorts", NAT)
        self.assertIn("_NatFacts", NAT)
        self.assertIn("cfPort = _natCfPorts.contains(s.port)", NAT)
        self.assertIn("_natStrategyPorts[x.portIdx! % _natStrategyPorts.length]", NAT)
        self.assertIn("_natStrategyPorts[spec.portIdx! % _natStrategyPorts.length]", NAT)
        self.assertIn("bool natRegisterDiscoveredPort(int port)", NAT)
        self.assertIn("if (port < 1 || port > 65535", NAT)
        self.assertIn("final portPool = List<int>.of(_natStrategyPorts)", NAT)
        self.assertIn("final newPortIndexes = <int>[", NAT)
        self.assertIn("portPool, 1, 86400", NAT)
        self.assertIn("for (final index in newPortIndexes)", NAT)
        self.assertIn("_natGrowKnownPortKeys", NAT)
        start = nip.index("Future<bool> _natTryScan")
        end = nip.index("// HOTFOLDER UI", start)
        scanner = nip[start:end]
        self.assertIn("natRegisterDiscoveredPort(port)", scanner)
        self.assertLess(scanner.index("if (hits.isEmpty)"), scanner.index("natRegisterDiscoveredPort(port)"))
        self.assertIn("'port': <String>[port.toString()]", scanner)
        self.assertIn("natRegisterDiscoveredPort(port)", extras)
        self.assertIn("_goldScan['port']", extras)

    def test_verified_clean_ip_inventory_grows_beyond_display_shortlist(self):
        extras = (ROOT / "lib" / "npv_am_extras.dart").read_text(encoding="utf-8")
        self.assertIn("_natDiscoveredCleanIps = <String, CleanIp>{}", NAT)
        self.assertIn("bool natRegisterDiscoveredCleanIp(CleanIp entry)", NAT)
        self.assertIn("entry.port < 1", NAT)
        self.assertIn("entry.port > 65535", NAT)
        self.assertIn("entry.ms <= 0", NAT)
        self.assertIn("parsed.isLoopback", NAT)
        self.assertIn("parsed.isMulticast", NAT)
        self.assertIn("..._natDiscoveredCleanIps.values", NAT)
        self.assertIn("_natIsCleanIpVerified(x.cleanIp!, x.cleanPort)", NAT)
        self.assertIn("_natIsCleanIpVerified(spec.cleanIp!, spec.cleanPort)", NAT)
        self.assertIn("_natIsCleanIpVerified(x.cleanIp!, x.cleanPort)", NAT[NAT.index("final pinnedCleanIpIsCurrent"):])
        self.assertIn("natRegisterDiscoveredCleanIp(CleanIp(value.ip, value.ms, value.port))", extras)
        self.assertIn("natRegisterDiscoveredCleanIp(c)", extras)
        self.assertIn("natRemoveDiscoveredCleanIp(v.ip, v.port)", extras)
        self.assertIn("natRemoveDiscoveredCleanIp(previous.ip, previous.port)", extras)

    def test_successful_dns_resolver_observations_expand_and_restore_dns_axis(self):
        extras = (ROOT / "lib" / "npv_am_extras.dart").read_text(encoding="utf-8")
        self.assertIn("natRegisterDiscoveredDns(String raw)", NAT)
        self.assertIn("InternetAddress.tryParse(raw.trim())", NAT)
        self.assertIn("_natDiscoveredDnsResolvers", NAT)
        self.assertIn("..._natDiscoveredDnsResolvers", NAT)
        self.assertIn("natRegisterDiscoveredDns(ip)", extras)
        self.assertIn("natRegisterDiscoveredDns(h.ip)", extras)
        dns_start = extras.index("Future<bool> goldAddDns")
        dns_end = extras.index("Future<void> goldMergeIps", dns_start)
        dns_writer = extras[dns_start:dns_end]
        self.assertLess(dns_writer.index("if (h.okCount <= 0) continue;"), dns_writer.index("natRegisterDiscoveredDns(h.ip)"))
        self.assertIn("final newDnsIndexes = <int>[", NAT)
        self.assertIn("for (final index in newDnsIndexes)", NAT)

    def test_generated_tuple_signature_includes_every_behavior_dimension(self):
        start = NAT.index("String _natSig(_NatSpec x)")
        end = NAT.index("_NatSpec _natMk(", start)
        signature = NAT[start:end]
        for field in (
            "x.fp", "x.alpn", "x.frag", "x.other", "x.port", "x.portIdx",
            "x.clean", "x.cleanIdx", "x.cleanIp", "x.cleanPort", "x.mux",
            "x.muxN", "x.sniHost", "x.v4", "x.tfo", "x.ed", "x.edN",
            "x.noise", "x.noiseK", "x.nodelay", "x.doh", "x.mode",
            "x.keep", "x.mss", "x.sniSwap", "x.tlsVersion",
            "x.echConfigList", "x.pinnedCertSha256", "x.allowInsecure",
            "x.serviceName", "x.path", "x.host", "x.sni", "x.pbk",
            "x.sid", "x.spx", "x.realityFp", "x.network",
            "x.queryStrategy", "x.trafficProfile",
        ):
            self.assertIn(field, signature)

    def test_removal_only_domain_refresh_does_not_skip_unvisited_tuples(self):
        start = NAT.index("int natGrow(int n)")
        end = NAT.index("List<String>? _natNamesC", start)
        generator = NAT[start:end]
        removal_start = generator.index("if (hadPreviousDomain &&")
        removal_end = generator.index("} else {", removal_start)
        removal = generator[removal_start:removal_end]
        self.assertIn("_natGrowCursor = BigInt.zero;", removal)
        self.assertIn("_natGrowOffset = BigInt.zero;", removal)
        self.assertIn("newPortIndexes.isEmpty", removal)
        self.assertIn("newAlpnIndexes.isEmpty", removal)
        self.assertNotIn("_natGrowCursor = total;", removal)

    def test_new_port_and_alpn_axes_receive_mixed_radix_priority(self):
        start = NAT.index("int natGrow(int n)")
        end = NAT.index("List<String>? _natNamesC", start)
        generator = NAT[start:end]
        self.assertIn("if (newAlpnIndexes.isNotEmpty)", generator)
        self.assertIn("const List<String> _natBaseAlpns", NAT)
        self.assertIn("where((value) => !_natBaseAlpns.contains(value))", generator)
        self.assertIn("final discoveredAlpnOffset = _natBaseAlpns.length + 1;", generator)
        self.assertIn("BigInt.from(discoveredAlpnOffset + newAlpnIndexes.first)", generator)
        self.assertIn("if (newPortIndexes.isNotEmpty)", generator)
        self.assertIn("targetValue += portPlace * BigInt.from(newPortIndexes.first + 1)", generator)
        self.assertIn("final portPlace = alpnPlace * BigInt.from(radices[10]);", generator)

    def test_matrix_and_config_validator_share_complete_utls_fingerprint_inventory(self):
        self.assertIn("const List<String> _natFingerprintProfiles", NAT)
        self.assertIn("'randomizednoalpn'", NAT[NAT.index("const List<String> _natFingerprintProfiles"):NAT.index("final Map<String, int> natVar")])
        self.assertIn("const fps = _natFingerprintProfiles;", NAT[NAT.index("List<_NatSpec> _natGenerate()"):NAT.index("final Set<String> _natGeneratedSignatures")])
        self.assertIn("const fps = _natFingerprintProfiles;", NAT[NAT.index("int natGrow(int n)"):NAT.index("List<String>? _natNamesC")])
        self.assertIn("..._natFingerprintProfiles", NAT[NAT.index("static const Set<String> _tlsFingerprintProfiles"):NAT.index("static const Set<String> supportedFeatures")])

    def test_cartesian_matrix_covers_sni_dns_and_clean_ip_together(self):
        start = NAT.index("int natGrow(int n)")
        end = NAT.index("List<String>? _natNamesC", start)
        generator = NAT[start:end]
        # These are independent mixed-radix axes decoded into one _NatSpec.
        # Their Cartesian product therefore includes SNI × resolver × clean-IP
        # triples without eagerly materializing an unbounded queue in RAM.
        self.assertIn("sniCount + 1", generator)
        self.assertIn("cleanPoolKey.length + 1", generator)
        self.assertIn("dnsPool.length + 1", generator)
        self.assertIn("sniSwap: sniIndex == 0 ? null : sniIndex - 1", generator)
        self.assertIn("cleanIp: cleanIndex == 0 ? null : cleanPool[cleanIndex - 1].ip", generator)
        self.assertIn("doh: dnsIndex == 0 ? null : dnsPool[dnsIndex - 1]", generator)
        self.assertIn("while (added < n && _natGrowCursor < total)", generator)
        self.assertIn("_natGrowCursor += BigInt.one", generator)

    def test_negotiated_alpn_is_discovered_from_tls_and_restored(self):
        nip = (ROOT / "lib" / "nip_scan.dart").read_text(encoding="utf-8")
        extras = (ROOT / "lib" / "npv_am_extras.dart").read_text(encoding="utf-8")
        self.assertIn("bool natRegisterDiscoveredAlpn(String raw)", NAT)
        self.assertIn("final discoveredAlpns = _natDiscoveredAlpns", NAT)
        self.assertIn("final newAlpnIndexes = <int>[", NAT)
        self.assertIn("_natQueueDiscovery(_natMk(alpn: discoveredAlpns[index]))", NAT)
        self.assertIn("_natGrowKnownAlpnKeys", NAT)
        self.assertIn("supportedProtocols: const <String>['h2', 'http/1.1']", nip)
        self.assertIn("sec.selectedProtocol", nip)
        self.assertIn("natRegisterDiscoveredAlpn(negotiatedAlpn)", nip)
        self.assertIn("'alpn': <String>[negotiatedAlpn]", nip)
        self.assertIn("natRegisterDiscoveredAlpn(value)", extras)
        self.assertIn("entry.key == 'alpn'", extras)

    def test_ptr_sni_candidates_are_handshake_checked_before_matrix_registration(self):
        nip = (ROOT / "lib" / "nip_scan.dart").read_text(encoding="utf-8")
        start = nip.index("Future<String?> nipFindFrontSni")
        start = nip.index("Future<String?> nipFindFrontSni")
        end = nip.index("/// همان کانفیگ را با IP و SNI جدید", start)
        finder = nip[start:end]
        self.assertIn(".reverse()", finder)
        self.assertIn("timeout(const Duration(seconds: 1))", finder)
        self.assertIn("nipFrontProbe(ip, port, candidate)", finder)
        self.assertIn("natRegisterDiscoveredSni(observed)", finder)
        self.assertLess(finder.index("nipFrontProbe(ip, port, candidate)"), finder.index("natRegisterDiscoveredSni(observed)"))

    def test_successful_front_sni_probe_is_persisted_into_live_matrix(self):
        nip = (ROOT / "lib" / "nip_scan.dart").read_text(encoding="utf-8")
        start = nip.index("Future<bool> _natTryScan")
        end = nip.index("// HOTFOLDER UI", start)
        scanner = nip[start:end]
        self.assertIn("final discoveredSnis = <String>{", scanner)
        self.assertIn("natRegisterDiscoveredSni(sni)", scanner)
        self.assertIn("goldAddScans(", scanner)
        self.assertIn("'sni': discoveredSnis.toList()", scanner)
        self.assertIn("shouldAbort: () => abort", scanner)


    def test_dpi_matrix_source_has_single_complete_generator_and_alpn_validator(self):
        # A previous source splice duplicated the latter half of this part file
        # and split the ALPN validator across unrelated declarations. Guard the
        # declarations directly so this cannot silently recur.
        self.assertEqual(NAT.count("int natGrow(int n)"), 1)
        self.assertEqual(NAT.count("void _natQueueDiscovery(_NatSpec spec)"), 1)
        self.assertEqual(NAT.count("bool natRegisterDiscoveredAlpn(String raw)"), 1)
        self.assertEqual(NAT.count("bool _isCfIp(String host)"), 1)
        self.assertEqual(NAT.count("bool _isWorkerOutbound(Map o)"), 1)

        start = NAT.index("bool natRegisterDiscoveredAlpn(String raw)")
        end = NAT.index("// Deterministic mixed-radix traversal", start)
        validator = NAT[start:end]
        self.assertIn("final value = raw;", validator)
        self.assertIn("RegExp(r'^[A-Za-z0-9][A-Za-z0-9._/-]*$').hasMatch(value)", validator)
        self.assertNotIn("raw.trim()", validator)
        self.assertNotIn("value.toLowerCase()", validator)
        self.assertIn("_natDiscoveredAlpnKeys.add(value)", validator)
        self.assertIn("_natDiscoveredAlpns.add(value)", validator)

        start = NAT.index("int natGrow(int n)")
        end = NAT.index("List<String>? _natNamesC", start)
        generator = NAT[start:end]
        self.assertIn("final discoveredAlpns = _natDiscoveredAlpns", generator)
        self.assertIn("final newAlpnIndexes = <int>[", generator)
        self.assertIn("_natQueueDiscovery(_natMk(alpn: discoveredAlpns[index]))", generator)
        self.assertIn("_natGrowKnownAlpnKeys", generator)

if __name__ == "__main__":
    unittest.main()
