import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:http/http.dart' as http;
import 'prefs_store.dart';

/// Persistent inventory of public Iranian domain, DNS and IP-range sources.
/// Every feed is tracked independently so one broken source cannot erase others.
class KingIranResourceCatalog {
  KingIranResourceCatalog._();
  static const _cacheKey='king_iran_resource_catalog_v2';
  static const refreshInterval=Duration(hours:24);
  static const _maxBytes=12*1024*1024, _maxItems=350000;
  static final _client=http.Client();
  static Timer? _timer;
  static bool _initialized=false, _busy=false;
  static DateTime? _lastSuccess;
  static final Map<String,Map<String,Set<String>>> _data={};
  static final Map<String,String> _etags={}, _modified={};
  static final Map<String,DateTime> _updated={};

  static const _domainCursorKey='king_iran_resource_domain_cursor_v1';
  static const _resolverCursorKey='king_iran_resource_resolver_cursor_v1';
  static const List<String> _v2flyCategoryIncludes=<String>[
    'category-ads-ir','category-bank-ir','category-bourse-ir','category-education-ir',
    'category-forums-ir','category-gov-ir','category-insurance-ir','category-media-ir',
    'category-news-ir','category-payment-ir','category-scholar-ir','category-shopping-ir',
    'category-social-media-ir','category-tech-ir','category-travel-ir','snapp',
  ];

  static const Map<String,String> sources={
    'iran-hosted-domains':'https://cdn.jsdelivr.net/gh/bootmortis/iran-hosted-domains@release/domains.txt',
    'v2fly-category-ir':'https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/category-ir',
    'iran-domain-ip-domains':'https://raw.githubusercontent.com/liketolivefree/iran_domain-ip/main/iran_domains_direct.txt',
    'iran-ip-ranges':'https://raw.githubusercontent.com/liketolivefree/iran_domain-ip/main/iran_ips_direct.txt',
    'ir-resolvers':'https://raw.githubusercontent.com/net2share/ir-resolvers/main/resolvers.txt',
    'iwmf-directory':'https://raw.githubusercontent.com/Chocolate4U/iwmf.ir-Mirror/main/data/iwmf.csv',
    'ito-gov-registry':'https://raw.githubusercontent.com/bootmortis/ito-gov-mirror/main/out/domains.csv',
    'enamad-registry':'https://raw.githubusercontent.com/bootmortis/enamad-mirror/main/out/domains.csv',
  };

  static Set<String> _all(String kind){
    final result=<String>{};
    for(final source in _data.values){result.addAll(source[kind]??const <String>{});}
    return Set.unmodifiable(result);
  }
  static Set<String> get domains=>_all('domains');
  static Set<String> get dnsResolvers=>_all('resolvers');
  static Set<String> get ipv4Networks=>_all('networks');
  static DateTime? get lastSuccessfulRefresh=>_lastSuccess;
  static Map<String,int> get sourceCounts=>Map.unmodifiable(_data.map((k,v)=>MapEntry(k,(v['domains']??const <String>{}).length+(v['resolvers']??const <String>{}).length+(v['networks']??const <String>{}).length)));
  static Map<String,DateTime> get sourceUpdatedAt=>Map.unmodifiable(_updated);

  static Future<void> initialize() async {
    if(_initialized)return;_initialized=true;
    await _load();
    unawaited(refreshIfDue());
    _timer=Timer.periodic(refreshInterval,(_)=>unawaited(refreshIfDue()));
  }

  static Future<bool> refreshIfDue({bool force=false}) async {
    if(!_initialized)await _load();
    final last=_lastSuccess;
    if(!force&&last!=null&&DateTime.now().toUtc().difference(last)<refreshInterval)return false;
    return refresh(force:force);
  }

  static Future<bool> refresh({bool force=false}) async {
    if(_busy)return false;_busy=true;var changed=false;
    try{
      final prefs=await SharedPreferences.getInstance();
      for(final entry in sources.entries){
        final key=entry.key,uri=Uri.parse(entry.value);
        try{
          final headers=<String,String>{'Accept':'text/plain, text/csv, */*;q=0.1','User-Agent':'KING-VPN-Iran-Resource-Catalog/2.0'};
          if(!force&&_etags[key]?.isNotEmpty==true)headers['If-None-Match']=_etags[key]!;
          if(!force&&_modified[key]?.isNotEmpty==true)headers['If-Modified-Since']=_modified[key]!;
          final response=await _client.get(uri,headers:headers).timeout(const Duration(seconds:30));
          if(response.statusCode==304){_updated[key]=DateTime.now().toUtc();changed=true;continue;}
          if(response.statusCode!=200||response.bodyBytes.isEmpty||response.bodyBytes.length>_maxBytes)continue;
          final parsed=_parseSource(key,utf8.decode(response.bodyBytes,allowMalformed:false));
          if(parsed.values.every((v)=>v.isEmpty))continue;
          _data[key]=parsed;
          final etag=response.headers['etag'],modified=response.headers['last-modified'];
          if(etag!=null)_etags[key]=etag;if(modified!=null)_modified[key]=modified;
          _updated[key]=DateTime.now().toUtc();changed=true;
        }catch(_){/* Keep last-known-good data for this feed. */}
      }
      // category-ir is a root index; ingest each referenced category file too.
      // Fixed path + allowlisted include identifiers prevent URL/path injection.
      final categoryRecord=_data.putIfAbsent('v2fly-category-ir',()=>{'domains':<String>{},'resolvers':<String>{},'networks':<String>{}});
      final categoryDomains=categoryRecord.putIfAbsent('domains',()=> <String>{})!;
      final included=await Future.wait(_v2flyCategoryIncludes.map((name) async {
        try {
          final response=await _client.get(Uri.parse('https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/'+name)).timeout(const Duration(seconds:20));
          if(response.statusCode!=200||response.bodyBytes.isEmpty||response.bodyBytes.length>_maxBytes)return <String>{};
          return parseDomainFeed(utf8.decode(response.bodyBytes,allowMalformed:false));
        } catch (_) { return <String>{}; }
      }));
      for(final page in included){final before=categoryDomains.length;categoryDomains.addAll(page);if(categoryDomains.length>before)changed=true;}
      if(changed){_lastSuccess=DateTime.now().toUtc();_updated['v2fly-category-ir-includes']=DateTime.now().toUtc();await _save(prefs);}
      return changed;
    }finally{_busy=false;}
  }

  static Map<String,Set<String>> _parseSource(String source,String body){
    final result=<String,Set<String>>{'domains':<String>{},'resolvers':<String>{},'networks':<String>{}};
    if(source=='ir-resolvers'){
      for(final line in const LineSplitter().convert(body)){
        final value=line.trim();
        final ip=InternetAddress.tryParse(value);
        if(ip!=null&&ip.type==InternetAddressType.IPv4&&!ip.isLoopback&&!ip.isLinkLocal&&!ip.isMulticast)result['resolvers']!.add(ip.address);
      }
    }else if(source=='iran-ip-ranges'){
      for(final line in const LineSplitter().convert(body)){
        final value=line.trim().split(',').first.trim();
        if(_validCidr(value))result['networks']!.add(value);
      }
    }else if(source=='ito-gov-registry'||source=='enamad-registry'||source=='iwmf-directory'){
      for(final line in const LineSplitter().convert(body).skip(1)){
        final cells=_csvCells(line);
        final indices=source=='ito-gov-registry'?[0]:source=='enamad-registry'?[2]:[1,2,3];
        for(final index in indices){
          if(index<cells.length){final host=_hostFromUrl(cells[index]);if(host!=null)result['domains']!.add(host);}
        }
        if(source=='ito-gov-registry'&&cells.length>2){
          for(final index in [1,2]){if(_validCidr(cells[index]))result['networks']!.add(cells[index]);}
        }
      }
    }else{
      result['domains']!.addAll(parseDomainFeed(body));
    }
    for(final values in result.values){if(values.length>_maxItems){final keep=values.take(_maxItems).toSet();values..clear()..addAll(keep);}}
    return result;
  }

  static List<String> _csvCells(String line){
    final cells=<String>[],buffer=StringBuffer();var quoted=false;
    for(var i=0;i<line.length;i++){
      final ch=line[i];
      if(ch=='"'){if(quoted&&i+1<line.length&&line[i+1]=='"'){buffer.write('"');i++;}else{quoted=!quoted;}}
      else if(ch==','&&!quoted){cells.add(buffer.toString());buffer.clear();}
      else{buffer.write(ch);}
    }
    cells.add(buffer.toString());return cells;
  }

  static String? _hostFromUrl(String raw){
    var value=raw.trim().replaceAll('"','');
    if(value.isEmpty||value=='http://'||value=='https://')return null;
    if(!value.contains('://'))value='https://$value';
    final uri=Uri.tryParse(value);if(uri==null||uri.host.isEmpty)return null;
    final host=uri.host.toLowerCase().replaceFirst(RegExp(r'^www\.'),'');
    return _validDomain(host)?host:null;
  }

  static bool _validDomain(String value){
    if(value.length>253||!value.contains('.')||InternetAddress.tryParse(value)!=null||!RegExp(r'^[a-z0-9.-]+$').hasMatch(value))return false;
    final labels=value.split('.');
    return labels.length>1&&!labels.any((x)=>x.isEmpty||x.length>63||x.startsWith('-')||x.endsWith('-'));
  }
  static bool _validCidr(String value){
    final parts=value.split('/');if(parts.length!=2)return false;
    final ip=InternetAddress.tryParse(parts[0]);
    final prefix=int.tryParse(parts[1]);
    return ip!=null&&ip.type==InternetAddressType.IPv4&&prefix!=null&&prefix>=0&&prefix<=32;
  }

  static List<String> parseCategoryIncludes(String input){
    final out=<String>{};
    for(final match in RegExp(r'^\s*include:([a-z0-9-]+)\s*
    final out=<String>{};
    for(final raw in const LineSplitter().convert(input)){
      var line=raw.trim().toLowerCase();
      if(line.isEmpty||line.startsWith('#')||line.startsWith('//'))continue;
      if(line.startsWith('domain:'))line=line.substring(7).trim();
      if(line.startsWith('full:'))line=line.substring(5).trim();
      if(line.startsWith('regexp:')||line.startsWith('keyword:')||line.startsWith('geosite:')||line.startsWith('geoip:')||line.startsWith('include:')||line.contains('*')||line.contains('/')||line.contains(' ')||line.contains('\t'))continue;
      line=line.replaceFirst(RegExp(r'\.$'),'');
      if(line.startsWith('www.'))line=line.substring(4);
      if(_validDomain(line)){out.add(line);if(out.length>=_maxItems)break;}
    }
    return out;
  }

  static Set<String> domainsFromSource(String source)=>Set.unmodifiable(_data[source]?['domains']??const <String>{});

  static Future<List<String>> nextDomainBatch({int limit=128}) async => _nextBatch(domains,_domainCursorKey,limit);
  static Future<List<String>> nextDnsResolverBatch({int limit=32}) async => _nextBatch(dnsResolvers,_resolverCursorKey,limit);
  static Future<List<String>> _nextBatch(Set<String> values,String key,int limit) async {
    final sorted=values.toList()..sort();
    if(sorted.isEmpty||limit<1)return const <String>[];
    final prefs=await SharedPreferences.getInstance();var cursor=prefs.getInt(key)??0;
    if(cursor<0||cursor>=sorted.length)cursor=0;
    final end=(cursor+limit).clamp(0,sorted.length);
    final page=sorted.sublist(cursor,end);
    await prefs.setInt(key,end>=sorted.length?0:end);
    return List<String>.unmodifiable(page);
  }
  static bool isIpv4InCidr(String address,String cidr){
    final ip=InternetAddress.tryParse(address),parts=cidr.split('/');
    if(ip==null||ip.type!=InternetAddressType.IPv4||parts.length!=2)return false;
    final network=InternetAddress.tryParse(parts[0]),prefix=int.tryParse(parts[1]);
    if(network==null||network.type!=InternetAddressType.IPv4||prefix==null||prefix<0||prefix>32)return false;
    int value(List<int> b)=>(b[0]<<24)|(b[1]<<16)|(b[2]<<8)|b[3];
    final mask=prefix==0?0:((0xffffffff<<(32-prefix))&0xffffffff);
    return (value(ip.rawAddress)&mask)==(value(network.rawAddress)&mask);
  }
  static bool isIranianIpv4(String address)=>ipv4Networks.any((cidr)=>isIpv4InCidr(address,cidr));

  static Future<void> _load() async {
    try{
      final prefs=await SharedPreferences.getInstance(),raw=prefs.getString(_cacheKey);
      if(raw==null||raw.isEmpty)return;
      final decoded=jsonDecode(raw);if(decoded is! Map||decoded['sources'] is! Map)return;
      for(final entry in (decoded['sources'] as Map).entries){
        final key=entry.key.toString(),value=entry.value;if(value is! Map)continue;
        final record=<String,Set<String>>{};
        for(final kind in ['domains','resolvers','networks']){
          final values=value[kind];
          if(values is List)record[kind]=values.map((x)=>x.toString()).toSet();
        }
        _data[key]=record;
        if(value['etag'] is String)_etags[key]=value['etag'];
        if(value['modified'] is String)_modified[key]=value['modified'];
        if(value['updated'] is String){final date=DateTime.tryParse(value['updated']);if(date!=null)_updated[key]=date.toUtc();}
      }
      if(decoded['last_success'] is String)_lastSuccess=DateTime.tryParse(decoded['last_success'])?.toUtc();
    }catch(_){/* Static source lists remain the fallback. */}
  }

  static Future<void> _save(SharedPreferences prefs) async {
    final records=<String,Object?>{};
    for(final key in sources.keys){
      final record=_data[key]??{};
      records[key]={
        'domains':(record['domains']??<String>{}).toList()..sort(),
        'resolvers':(record['resolvers']??<String>{}).toList()..sort(),
        'networks':(record['networks']??<String>{}).toList()..sort(),
        'etag':_etags[key],'modified':_modified[key],'updated':_updated[key]?.toIso8601String(),
      };
    }
    await prefs.setString(_cacheKey,jsonEncode({'version':2,'last_success':_lastSuccess?.toIso8601String(),'sources':records}));
  }
  static void dispose(){_timer?.cancel();_timer=null;_client.close();_initialized=false;}
}
,multiLine:true).allMatches(input)){
      final name=match.group(1);
      if(name!=null&&RegExp(r'^[a-z0-9-]+
    final out=<String>{};
    for(final raw in const LineSplitter().convert(input)){
      var line=raw.trim().toLowerCase();
      if(line.isEmpty||line.startsWith('#')||line.startsWith('//'))continue;
      if(line.startsWith('domain:'))line=line.substring(7).trim();
      if(line.startsWith('full:'))line=line.substring(5).trim();
      if(line.startsWith('regexp:')||line.startsWith('keyword:')||line.startsWith('geosite:')||line.startsWith('geoip:')||line.startsWith('include:')||line.contains('*')||line.contains('/')||line.contains(' ')||line.contains('\t'))continue;
      line=line.replaceFirst(RegExp(r'\.$'),'');
      if(line.startsWith('www.'))line=line.substring(4);
      if(_validDomain(line)){out.add(line);if(out.length>=_maxItems)break;}
    }
    return out;
  }

  static Future<void> _load() async {
    try{
      final prefs=await SharedPreferences.getInstance(),raw=prefs.getString(_cacheKey);
      if(raw==null||raw.isEmpty)return;
      final decoded=jsonDecode(raw);if(decoded is! Map||decoded['sources'] is! Map)return;
      for(final entry in (decoded['sources'] as Map).entries){
        final key=entry.key.toString(),value=entry.value;if(value is! Map)continue;
        final record=<String,Set<String>>{};
        for(final kind in ['domains','resolvers','networks']){
          final values=value[kind];
          if(values is List)record[kind]=values.map((x)=>x.toString()).toSet();
        }
        _data[key]=record;
        if(value['etag'] is String)_etags[key]=value['etag'];
        if(value['modified'] is String)_modified[key]=value['modified'];
        if(value['updated'] is String){final date=DateTime.tryParse(value['updated']);if(date!=null)_updated[key]=date.toUtc();}
      }
      if(decoded['last_success'] is String)_lastSuccess=DateTime.tryParse(decoded['last_success'])?.toUtc();
    }catch(_){/* Static source lists remain the fallback. */}
  }

  static Future<void> _save(SharedPreferences prefs) async {
    final records=<String,Object?>{};
    for(final key in sources.keys){
      final record=_data[key]??{};
      records[key]={
        'domains':(record['domains']??<String>{}).toList()..sort(),
        'resolvers':(record['resolvers']??<String>{}).toList()..sort(),
        'networks':(record['networks']??<String>{}).toList()..sort(),
        'etag':_etags[key],'modified':_modified[key],'updated':_updated[key]?.toIso8601String(),
      };
    }
    await prefs.setString(_cacheKey,jsonEncode({'version':2,'last_success':_lastSuccess?.toIso8601String(),'sources':records}));
  }
  static void dispose(){_timer?.cancel();_timer=null;_client.close();_initialized=false;}
}
).hasMatch(name))out.add(name);
    }
    return out.toList(growable:false);
  }

  static Set<String> parseDomainFeed(String input){
    final out=<String>{};
    for(final raw in const LineSplitter().convert(input)){
      var line=raw.trim().toLowerCase();
      if(line.isEmpty||line.startsWith('#')||line.startsWith('//'))continue;
      if(line.startsWith('domain:'))line=line.substring(7).trim();
      if(line.startsWith('full:'))line=line.substring(5).trim();
      if(line.startsWith('regexp:')||line.startsWith('keyword:')||line.startsWith('geosite:')||line.startsWith('geoip:')||line.startsWith('include:')||line.contains('*')||line.contains('/')||line.contains(' ')||line.contains('\t'))continue;
      line=line.replaceFirst(RegExp(r'\.$'),'');
      if(line.startsWith('www.'))line=line.substring(4);
      if(_validDomain(line)){out.add(line);if(out.length>=_maxItems)break;}
    }
    return out;
  }

  static Future<void> _load() async {
    try{
      final prefs=await SharedPreferences.getInstance(),raw=prefs.getString(_cacheKey);
      if(raw==null||raw.isEmpty)return;
      final decoded=jsonDecode(raw);if(decoded is! Map||decoded['sources'] is! Map)return;
      for(final entry in (decoded['sources'] as Map).entries){
        final key=entry.key.toString(),value=entry.value;if(value is! Map)continue;
        final record=<String,Set<String>>{};
        for(final kind in ['domains','resolvers','networks']){
          final values=value[kind];
          if(values is List)record[kind]=values.map((x)=>x.toString()).toSet();
        }
        _data[key]=record;
        if(value['etag'] is String)_etags[key]=value['etag'];
        if(value['modified'] is String)_modified[key]=value['modified'];
        if(value['updated'] is String){final date=DateTime.tryParse(value['updated']);if(date!=null)_updated[key]=date.toUtc();}
      }
      if(decoded['last_success'] is String)_lastSuccess=DateTime.tryParse(decoded['last_success'])?.toUtc();
    }catch(_){/* Static source lists remain the fallback. */}
  }

  static Future<void> _save(SharedPreferences prefs) async {
    final records=<String,Object?>{};
    for(final key in sources.keys){
      final record=_data[key]??{};
      records[key]={
        'domains':(record['domains']??<String>{}).toList()..sort(),
        'resolvers':(record['resolvers']??<String>{}).toList()..sort(),
        'networks':(record['networks']??<String>{}).toList()..sort(),
        'etag':_etags[key],'modified':_modified[key],'updated':_updated[key]?.toIso8601String(),
      };
    }
    await prefs.setString(_cacheKey,jsonEncode({'version':2,'last_success':_lastSuccess?.toIso8601String(),'sources':records}));
  }
  static void dispose(){_timer?.cancel();_timer=null;_client.close();_initialized=false;}
}
