enum KingCapabilityStatus { supported, applied, verified, unsupported, invalid, notApplied, pending, degraded, experimental, deprecated, requiresRestart, validationFailed }
enum KingCapabilitySecurityClass { standard, defensive, isolatedLabOnly }
class KingCapabilityEvidence {
  const KingCapabilityEvidence({this.configurationApplied=false,this.runtimeObserved=false,
    this.tunnelTrafficVerified=false,this.dnsLeakCheckPassed=false,this.ipLeakCheckPassed=false,
    this.testReference,this.observedAt,this.detail=''});
  final bool configurationApplied,runtimeObserved,tunnelTrafficVerified,dnsLeakCheckPassed,ipLeakCheckPassed;
  final String? testReference; final DateTime? observedAt; final String detail;
  bool get supportsVerification => configurationApplied&&runtimeObserved&&tunnelTrafficVerified&&
    dnsLeakCheckPassed&&ipLeakCheckPassed&&testReference!=null&&testReference!.trim().isNotEmpty&&observedAt!=null;
}
class KingCapabilityDescriptor {
  const KingCapabilityDescriptor({required this.id,required this.name,required this.category,
    required this.description,required this.owner,required this.status,required this.securityClass,
    this.aliases=const[],this.supportedCores=const[],this.supportedVersions=const[],
    this.platforms=const['android'],this.requiredParameters=const[],this.resourceNotes='',
    this.failureReason,this.recoveryStrategy,this.evidence=const KingCapabilityEvidence()});
  final String id,name,category,description,owner; final KingCapabilityStatus status;
  final KingCapabilitySecurityClass securityClass;
  final List<String> aliases,supportedCores,supportedVersions,platforms,requiredParameters;
  final String resourceNotes; final String? failureReason,recoveryStrategy;
  final KingCapabilityEvidence evidence;
  bool get isVerified=>status==KingCapabilityStatus.verified&&evidence.supportsVerification;
}
class KingCapabilityRegistry {
  KingCapabilityRegistry([Iterable<KingCapabilityDescriptor> initial=standard]) { for(final item in initial){register(item);} }
  final Map<String,KingCapabilityDescriptor> _byId={}; final Map<String,String> _aliasToId={};
  List<KingCapabilityDescriptor> get all=>List.unmodifiable(_byId.values);
  KingCapabilityDescriptor? operator [](String idOrAlias){final id=_aliasToId[idOrAlias]??idOrAlias;return _byId[id];}
  void register(KingCapabilityDescriptor capability){
    final id=capability.id.trim();
    if(id.isEmpty||_byId.containsKey(id))throw ArgumentError('Capability ID must be non-empty and unique: $id');
    if(capability.status==KingCapabilityStatus.verified&&!capability.evidence.supportsVerification)
      throw ArgumentError('VERIFIED requires runtime, traffic and leak evidence: $id');
    final aliases=capability.aliases.map((e)=>e.trim()).where((e)=>e.isNotEmpty).toSet();
    for(final alias in aliases){if(alias==id||_byId.containsKey(alias)||_aliasToId.containsKey(alias))throw ArgumentError('Capability alias collision: $alias');}
    _byId[id]=capability;for(final alias in aliases){_aliasToId[alias]=id;}
  }
  void update(KingCapabilityDescriptor capability){
    if(!_byId.containsKey(capability.id))throw ArgumentError('Unknown capability ID: '+capability.id);
    if(capability.status==KingCapabilityStatus.verified&&!capability.evidence.supportsVerification)
      throw ArgumentError('VERIFIED requires runtime, traffic and leak evidence: '+capability.id);
    final old=_byId[capability.id]!;
    for(final alias in old.aliases){_aliasToId.remove(alias);} _byId.remove(capability.id);
    try{register(capability);}catch(_){_byId[old.id]=old;for(final alias in old.aliases){_aliasToId[alias]=old.id;}rethrow;}
  }
  static const List<KingCapabilityDescriptor> standard=[
    KingCapabilityDescriptor(id:'config.round_trip',name:'Lossless Config Round-Trip',category:'configuration',owner:'KING Unified Engine / Config Forgery',description:'Preserve supported and unknown fields across parse/serialize cycles.',status:KingCapabilityStatus.supported,securityClass:KingCapabilitySecurityClass.standard,aliases:['config.serialization','unknown-field-preservation'],supportedCores:['xray'],requiredParameters:['originalPayload']),
    KingCapabilityDescriptor(id:'tls.sni_host_preservation',name:'SNI and Host Preservation',category:'tls',owner:'KING Unified Engine / TLS compatibility',description:'Preserve user-supplied host and SNI values; never silently disable certificate validation.',status:KingCapabilityStatus.supported,securityClass:KingCapabilitySecurityClass.standard,aliases:['sni-preservation','host-preservation'],supportedCores:['xray']),
    KingCapabilityDescriptor(id:'tls.ech_structural_validation',name:'ECH Structural Validation',category:'tls',owner:'KING Unified Engine / TLS compatibility',description:'Validate ECHConfigList framing and preserve structurally valid opaque versions.',status:KingCapabilityStatus.supported,securityClass:KingCapabilitySecurityClass.standard,aliases:['ech-preservation'],supportedCores:['xray']),
    KingCapabilityDescriptor(id:'tls.ja3_ja4_analysis',name:'JA3 / JA4 Fingerprint Analysis',category:'tls',owner:'KING Unified Engine / fingerprint analysis',description:'Analyze observed TLS fingerprints for compatibility diagnostics; analysis alone does not spoof a client.',status:KingCapabilityStatus.supported,securityClass:KingCapabilitySecurityClass.defensive,aliases:['tls-fingerprint-analysis'],supportedCores:['xray']),
    KingCapabilityDescriptor(id:'dns.resolver_health',name:'DNS Resolver Health and Failover',category:'dns',owner:'KING Unified Engine / DNS intelligence',description:'Track resolver health, timeouts and recovery without treating DNS success as tunnel proof.',status:KingCapabilityStatus.supported,securityClass:KingCapabilitySecurityClass.standard,aliases:['dns-recovery','multi-resolver']),
    KingCapabilityDescriptor(id:'network.global_domestic_evidence',name:'Independent Global / Domestic Evidence',category:'network',owner:'KING Unified Engine / Smart Pilot',description:'Keep domestic and global reachability evidence independent and confidence-scored.',status:KingCapabilityStatus.supported,securityClass:KingCapabilitySecurityClass.standard,aliases:['net-melli-detection']),
    KingCapabilityDescriptor(id:'transport.ipv4_ipv6_health',name:'IPv4 / IPv6 Path Health',category:'transport',owner:'KING Unified Engine / route intelligence',description:'Track IPv4 and IPv6 independently and expose unknown evidence as unknown.',status:KingCapabilityStatus.supported,securityClass:KingCapabilitySecurityClass.standard,aliases:['dual-stack-health']),
    KingCapabilityDescriptor(id:'transport.adaptive_recovery',name:'Adaptive Recovery and Failover',category:'recovery',owner:'KING Unified Engine / continuity',description:'Serialize teardown, retry and recovery; verify real data-plane traffic before accepting a path.',status:KingCapabilityStatus.supported,securityClass:KingCapabilitySecurityClass.standard,aliases:['connection-continuity']),
    KingCapabilityDescriptor(id:'transport.packet_boundary_lab',name:'Packet Boundary Research Profiles',category:'dpi-research',owner:'KING Unified Engine / isolated lab',description:'Desync, sequence overlap, SYN data and packet-confusion techniques are catalogued for isolated defensive simulation only.',status:KingCapabilityStatus.experimental,securityClass:KingCapabilitySecurityClass.isolatedLabOnly,aliases:['tcp-desync-lab','syn-data-lab','seqovl-lab']),
    KingCapabilityDescriptor(id:'transport.traffic_shape_analysis',name:'Traffic Shape Analysis',category:'dpi-research',owner:'KING Unified Engine / defensive analysis',description:'Analyze packet-size and timing distributions for diagnosis; no third-party traffic manipulation is performed.',status:KingCapabilityStatus.experimental,securityClass:KingCapabilitySecurityClass.defensive,aliases:['flow-timing-analysis','packet-size-analysis']),
    KingCapabilityDescriptor(id:'transport.tor_bridge_compatibility',name:'Tor Bridge Compatibility Inventory',category:'transport',owner:'KING Unified Engine / compatibility registry',description:'Track supported bridge transports as compatibility metadata; no separate Tor core is bundled.',status:KingCapabilityStatus.pending,securityClass:KingCapabilitySecurityClass.standard,aliases:['snowflake-compatibility','webtunnel-compatibility']),
    KingCapabilityDescriptor(id:'core.hysteria2.runtime',name:'Hysteria 2 Runtime Adapter',category:'core-adapter',owner:'KING Unified Engine',description:'Requires an existing native runtime bridge; source parsing is not runtime support.',status:KingCapabilityStatus.unsupported,securityClass:KingCapabilitySecurityClass.standard,supportedCores:['hysteria2'],failureReason:'No executable Android runtime adapter is present in the supplied ZIP.'),
    KingCapabilityDescriptor(id:'core.singbox.runtime',name:'sing-box Runtime Adapter',category:'core-adapter',owner:'KING Unified Engine',description:'Requires an existing native runtime bridge and exclusive TUN lifecycle integration.',status:KingCapabilityStatus.unsupported,securityClass:KingCapabilitySecurityClass.standard,supportedCores:['sing_box'],failureReason:'No executable Android runtime adapter is present in the supplied ZIP.'),
    KingCapabilityDescriptor(id:'core.shadowsocks.runtime',name:'Shadowsocks Runtime Adapter',category:'core-adapter',owner:'KING Unified Engine',description:'Profile parsing and feed records do not constitute an executable runtime.',status:KingCapabilityStatus.unsupported,securityClass:KingCapabilitySecurityClass.standard,supportedCores:['shadowsocks'],failureReason:'No independent executable Android runtime is present in the supplied ZIP.'),
    KingCapabilityDescriptor(id:'core.wireguard.runtime',name:'WireGuard Runtime Adapter',category:'core-adapter',owner:'KING Unified Engine',description:'Requires the existing native WireGuard runtime and tested handoff; no new core is introduced here.',status:KingCapabilityStatus.unsupported,securityClass:KingCapabilitySecurityClass.standard,supportedCores:['wireguard'],failureReason:'No executable Android WireGuard runtime is present in the supplied ZIP.'),
    KingCapabilityDescriptor(id:'core.amneziawg.runtime',name:'AmneziaWG Runtime Adapter',category:'core-adapter',owner:'KING Unified Engine',description:'Requires an existing native AmneziaWG runtime; obfuscation parameters alone are not runtime support.',status:KingCapabilityStatus.unsupported,securityClass:KingCapabilitySecurityClass.standard,supportedCores:['amneziawg'],failureReason:'No executable Android AmneziaWG runtime is present in the supplied ZIP.'),
    KingCapabilityDescriptor(id:'core.nthlink.runtime',name:'nthLink / Leaf Runtime Adapter',category:'core-adapter',owner:'KING Unified Engine',description:'Requires its provider/backend runtime and integration contract.',status:KingCapabilityStatus.unsupported,securityClass:KingCapabilitySecurityClass.standard,supportedCores:['nthlink'],failureReason:'No executable Android runtime or provider backend is present in the supplied ZIP.'),
  ];
}