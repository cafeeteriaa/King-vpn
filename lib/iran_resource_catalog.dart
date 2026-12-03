import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:http/http.dart' as http;
import 'prefs_store.dart';
import 'iran_operator_registry.dart';

/// Persistent inventory of public Iranian domain, DNS and IP-range sources.
/// Every feed is tracked independently so one broken source cannot erase others.
class KingIranResourceCatalog {
  KingIranResourceCatalog._();
  static const _cacheKey='king_iran_resource_catalog_v2';
  static const refreshInterval=Duration(hours:6);
  static const discoveryInterval=Duration(days:1);
  static const _discoveryCacheKey='king_iran_resource_discovery_v1';
  static const _maxBytes=12*1024*1024, _maxItems=350000;
  static const _asnHolderBatchSize=24, _asnHolderConcurrency=3;
  static const _asnHolderRetryInterval=Duration(days:30);
  static bool _asnEnriching=false;
  static final Map<String,String> _asnHolderNames={};
  static final Map<String,DateTime> _asnHolderCheckedAt={}, _asnHolderRetryAt={};
  static final _client=http.Client();
  static Timer? _timer;
  static bool _initialized=false, _busy=false, _discovering=false;
  static DateTime? _lastDiscovery;
  static final Map<String,String> _discoveredSources={};
  static DateTime? _lastSuccess;
  static final Map<String,Map<String,Set<String>>> _data={};
  static final Map<String,String> _etags={}, _modified={};
  static final Map<String,DateTime> _updated={};

  /// Operator/provider directory is independent from URL-based resource feeds.
  static List<IranOperatorRecord> get operators => KingIranOperatorRegistry.all;
  static int get operatorCount => operators.length;
  static Set<String> get asns => _all('asns');
  static Set<String> get organizations => Set.unmodifiable(operators.map((item)=>item.name));
  static int get organizationCount => operators.length;
  static int get enrichedAsnHolderCount => _asnHolderNames.length;
  static Map<String,String> get asnHolderNames => Map.unmodifiable(_asnHolderNames);

  static const Map<String,String> sources={
    // Iranian domain and service inventories.
    'iran-hosted-domains':'https://cdn.jsdelivr.net/gh/bootmortis/iran-hosted-domains@release/domains.txt',
    'v2fly-category-ir':'https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/category-ir',
    'iran-domain-ip-domains':'https://raw.githubusercontent.com/liketolivefree/iran_domain-ip/main/iran_domains_direct.txt',
    'iran-ip-ranges':'https://raw.githubusercontent.com/liketolivefree/iran_domain-ip/main/iran_ips_direct.txt',
    // Independent, automatically refreshed IPv4/IPv6 inventories.
    'iran-ipv4-ripe-derived':'https://raw.githubusercontent.com/farshidmousavii/iran-ip-ranges/main/dist/raw/ipv4.txt',
    'iran-ipv6-ripe-derived':'https://raw.githubusercontent.com/farshidmousavii/iran-ip-ranges/main/dist/raw/ipv6.txt',
    'iran-ipv4-xylem':'https://raw.githubusercontent.com/ravenscourt/xylem-ip-db/main/lists/ir.ipv4.txt',
    'iran-ipv6-xylem':'https://raw.githubusercontent.com/ravenscourt/xylem-ip-db/main/lists/ir.ipv6.txt',
    'iran-ipv4-daily-ripe':'https://raw.githubusercontent.com/aminvakil/ir-ip-list/main/ipv4.txt',
    'iran-ip-ranges-arastu':'https://raw.githubusercontent.com/arastu/iran_ip_ranges/master/iran_ip_range.txt',
    // Distinct registered allocation and routed-prefix inventories.
    'iran-ipv4-registered-kaajoosh':'https://raw.githubusercontent.com/KAJOOSH/iran-ip-database/main/output/iran_registered_ipv4.txt',
    'iran-ipv6-registered-kaajoosh':'https://raw.githubusercontent.com/KAJOOSH/iran-ip-database/main/output/iran_registered_ipv6.txt',
    'iran-ipv4-routed-kaajoosh':'https://raw.githubusercontent.com/KAJOOSH/iran-ip-database/main/output/iran_routed_ipv4.txt',
    'iran-ipv6-routed-kaajoosh':'https://raw.githubusercontent.com/KAJOOSH/iran-ip-database/main/output/iran_routed_ipv6.txt',
    'iran-ipv4-cidr-mk990':'https://raw.githubusercontent.com/mk990/iran-cidr/master/ir-cidr.txt',
    'iran-ipv4-javid-mask':'https://raw.githubusercontent.com/Iman/javid-mask/main/sifter/ansible/files/iranian-ips.txt',
    // ISP-to-ASN and data-center facility registries.
    'iran-isp-asn-registry':'https://raw.githubusercontent.com/Kiya6955/IR-ISP-Blocker/main/data/isps.json',
    'datacentermap-iran-directory':'https://www.datacentermap.com/iran/',
    'ripe-country-resource-list':'https://stat.ripe.net/data/country-resource-list/data.json?resource=ir',
    'ripe-iran-lir-directory':'https://www.ripe.net/membership/member-support/list-of-members/IR/',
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
  static Set<String> get ipv6Networks=>_all('ipv6Networks');
  static DateTime? get lastSuccessfulRefresh=>_lastSuccess;
  static Map<String,int> get sourceCounts=>Map.unmodifiable(_data.map((k,v)=>MapEntry(k,(v['domains']??const <String>{}).length+(v['resolvers']??const <String>{}).length+(v['networks']??const <String>{}).length+(v['ipv6Networks']??const <String>{}).length+(v['asns']??const <String>{}).length+(v['organizations']??const <String>{}).length)));
  static Map<String,DateTime> get sourceUpdatedAt=>Map.unmodifiable(_updated);

  static Future<void> initialize() async {
    if(_initialized)return;_initialized=true;
    await _load();
    unawaited(_discoverAndRefresh());
    _timer=Timer.periodic(refreshInterval,(_){
      unawaited(refresh().then((_) async { await enrichAsnHolders(); }));
      final last=_lastDiscovery;
      if(last==null||DateTime.now().toUtc().difference(last)>=discoveryInterval){unawaited(discoverSources());}
    });
  }

  static Future<void> _discoverAndRefresh() async {
    await refresh();
    await enrichAsnHolders();
    await discoverSources();
  }

  /// WorkManager entry point. Restores ETags and last-known-good state before
  /// refreshing, without creating a foreground timer or racing initialize().
  static Future<bool> refreshInBackground() async {
    if(!_initialized){await _load();_initialized=true;}
    final refreshed=await refresh();
    await enrichAsnHolders();
    await discoverSources();
    return refreshed;
  }

  static Future<bool> refresh({bool force=false}) async {
    if(_busy)return false;_busy=true;var changed=false;
    try{
      final prefs=await SharedPreferences.getInstance();
      final allSources=<String,String>{...sources,..._discoveredSources};
      for(final entry in allSources.entries){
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
          if((parsed['organizations']??const <String>{}).isNotEmpty){
            final discovered=<IranOperatorRecord>[];
            for(final encoded in parsed['organizations']??const <String>{}){
              try{
                final item=IranOperatorRecord.fromJson(jsonDecode(encoded));
                if(item!=null)discovered.add(item);
              }catch(_){/* Ignore malformed individual registry records. */}
            }
            KingIranOperatorRegistry.mergeDiscovered(discovered);
          }
          final etag=response.headers['etag'],modified=response.headers['last-modified'];
          if(etag!=null)_etags[key]=etag;if(modified!=null)_modified[key]=modified;
          _updated[key]=DateTime.now().toUtc();changed=true;
        }catch(_){/* Keep last-known-good data for this feed. */}
      }
      if(changed){_lastSuccess=DateTime.now().toUtc();await _save(prefs);}
      return changed;
    }finally{_busy=false;}
  }

  /// Discovers additional public Iranian feeds from GitHub repository metadata.
  /// Only recognizable small data files are imported; content is parsed, never executed.
  static Future<bool> discoverSources({bool force=false}) async {
    if(_discovering)return false;
    final last=_lastDiscovery;
    if(!force&&last!=null&&DateTime.now().toUtc().difference(last)<discoveryInterval)return false;
    _discovering=true;
    var completedSearch=false,added=false;
    try{
      const searches=<String>[
        'iran ip ranges', 'iran ipv4 ipv6 cidr', 'iran domains hosted',
        'iran dns resolvers', 'iran isp asn registry', 'iran network prefixes',
      ];
      bool safeSegment(String value)=>value.isNotEmpty&&value.split('').every((ch)=>RegExp(r'[A-Za-z0-9_.-]').hasMatch(ch));
      for(final query in searches){
        final searchUri=Uri.https('api.github.com','/search/repositories',{'q':query,'sort':'updated','per_page':'8'});
        try{
          final response=await _client.get(searchUri,headers:const {'Accept':'application/vnd.github+json','User-Agent':'KING-VPN-Iran-Resource-Discovery/1.0'}).timeout(const Duration(seconds:12));
          if(response.statusCode!=200)continue;
          completedSearch=true;
          final payload=jsonDecode(utf8.decode(response.bodyBytes,allowMalformed:false));
          final items=payload is Map?payload['items']:null;
          if(items is! List)continue;
          var inspectedRepos=0;
          for(final item in items){
            if(inspectedRepos>=4||_discoveredSources.length>=500)break;
            if(item is! Map)continue;
            final fullName=(item['full_name']??'').toString();
            final description=(item['description']??'').toString().toLowerCase();
            final branch=(item['default_branch']??'').toString();
            final repoParts=fullName.split('/');
            if(repoParts.length!=2||!repoParts.every(safeSegment)||!safeSegment(branch)||
               (!fullName.toLowerCase().contains('iran')&&!description.contains('iran')))continue;
            inspectedRepos++;
            try{
              final treeUri=Uri.https('api.github.com','/repos/$fullName/git/trees/$branch',{'recursive':'1'});
              final treeResponse=await _client.get(treeUri,headers:const {'Accept':'application/vnd.github+json','User-Agent':'KING-VPN-Iran-Resource-Discovery/1.0'}).timeout(const Duration(seconds:8));
              if(treeResponse.statusCode!=200||treeResponse.bodyBytes.length>4*1024*1024)continue;
              final treePayload=jsonDecode(utf8.decode(treeResponse.bodyBytes,allowMalformed:false));
              final tree=treePayload is Map?treePayload['tree']:null;
              if(tree is! List)continue;
              var inspectedFiles=0;
              for(final node in tree){
                if(inspectedFiles>=3||_discoveredSources.length>=100)break;
                if(node is! Map||node['type']!='blob')continue;
                final path=(node['path']??'').toString();
                final size=node['size'] is num?(node['size'] as num).toInt():0;
                final kind=classifyDiscoveredFeedPath(path);
                if(kind==null||size<=0||size>2*1024*1024)continue;
                final key='discovered:$kind:$fullName:$path';
                if(_discoveredSources.containsKey(key))continue;
                inspectedFiles++;
                try{
                  final encodedPath=path.split('/').map(Uri.encodeComponent).join('/');
                  final rawUrl='https://raw.githubusercontent.com/'+fullName+'/'+Uri.encodeComponent(branch)+'/'+encodedPath;
                  final rawUri=Uri.parse(rawUrl);
                  final feed=await _client.get(rawUri,headers:const {'User-Agent':'KING-VPN-Iran-Resource-Discovery/1.0'}).timeout(const Duration(seconds:10));
                  if(feed.statusCode!=200||feed.bodyBytes.isEmpty||feed.bodyBytes.length>2*1024*1024)continue;
                  final body=utf8.decode(feed.bodyBytes,allowMalformed:false);
                  final parsed=_parseDiscoveredSource(kind,body);
                  if(parsed.values.every((values)=>values.isEmpty))continue;
                  _discoveredSources[key]=rawUri.toString();
                  _data[key]=parsed;
                  _updated[key]=DateTime.now().toUtc();
                  final etag=feed.headers['etag'],modified=feed.headers['last-modified'];
                  if(etag!=null)_etags[key]=etag;
                  if(modified!=null)_modified[key]=modified;
                  added=true;
                }catch(_){/* Invalid third-party feed is ignored; existing records remain. */}
              }
            }catch(_){/* One unavailable repository cannot stop discovery of others. */}
          }
        }catch(_){/* Search API failures are retried on a later launch/interval. */}
      }
      if(completedSearch){
        _lastDiscovery=DateTime.now().toUtc();
        final prefs=await SharedPreferences.getInstance();
        await _save(prefs);
      }
      return added;
    }finally{_discovering=false;}
  }

  /// Classifies recognizable data-file names; arbitrary repository files are ignored.
  static String? classifyDiscoveredFeedPath(String path){
    final value=path.toLowerCase();
    final extension=value.split('.').last;
    if(extension=='json'&&(value.contains('isp')||value.contains('asn')))return 'ispRegistry';
    if(!const {'txt','csv','list'}.contains(extension))return null;
    if(value.contains('resolver')||value.contains('dns'))return 'resolvers';
    if(value.contains('isp')||value.contains('asn'))return 'ispRegistry';
    if(value.contains('ipv6'))return 'ipv6Networks';
    if(value.contains('cidr')||value.contains('range')||value.contains('ipv4')||value.contains('ip-list')||value.contains('iran-ip')||value.contains('ips'))return 'networks';
    if(value.contains('domain')||value.contains('geosite')||value.contains('host'))return 'domains';
    return null;
  }

  static Map<String,Set<String>> _parseDiscoveredSource(String kind,String body){
    final result=<String,Set<String>>{'domains':<String>{},'resolvers':<String>{},'networks':<String>{},'ipv6Networks':<String>{},'asns':<String>{},'organizations':<String>{}};
    if(kind=='domains'){
      result['domains']!.addAll(parseDomainFeed(body));
    }else if(kind=='resolvers'){
      for(final line in const LineSplitter().convert(body)){
        final value=line.trim();
        final ip=InternetAddress.tryParse(value);
        if(ip!=null)result['resolvers']!.add(ip.address);
      }
    }else if(kind=='networks'){
      result['networks']!.addAll(parseCidrFeed(body));
    }else if(kind=='ipv6Networks'){
      result['ipv6Networks']!.addAll(parseCidrFeed(body,ipv6:true));
    }else if(kind=='ispRegistry'){
      for(final item in KingIranOperatorRegistry.parseIranIspRegistry(body)){
        result['organizations']!.add(jsonEncode(item.toJson()));
        for(final alias in item.aliases){if(RegExp(r'^AS[0-9]{1,10}
  }

  /// Parses the authoritative RIPE country-resource-list ASN array.
  static Set<String> parseRipeAsnResourceList(String body){
    final out=<String>{};
    try{
      final decoded=jsonDecode(body);
      final data=decoded is Map?decoded['data']:null;
      final resources=data is Map?data['resources']:null;
      final values=resources is Map?resources['asn']:null;
      if(values is List){
        for(final value in values){
          final digits=value.toString().trim().replaceFirst(RegExp(r'^[Aa][Ss]'),'');
          if(RegExp(r'^[0-9]{1,10}$').hasMatch(digits))out.add('AS'+digits);
        }
      }
    }catch(_){/* Invalid RIPE data is rejected. */}
    return Set.unmodifiable(out);
  }

  /// Returns the registrant organization name from a RIPE RDAP aut-num object.
  static String? parseRipeAsnHolder(String body){
    try{
      final decoded=jsonDecode(body);
      final entities=decoded is Map?decoded['entities']:null;
      if(entities is! List)return null;
      String? readOrganization(Object? entity){
        if(entity is! Map)return null;
        final vcard=entity['vcardArray'];
        if(vcard is! List||vcard.length<2||vcard[1] is! List)return null;
        String? kind,name;
        for(final field in vcard[1] as List){
          if(field is! List||field.length<4)continue;
          final key=field[0].toString().toLowerCase();
          final value=field[3]?.toString().trim();
          if(key=='kind')kind=value?.toLowerCase();
          if(key=='fn')name=value;
        }
        return kind=='org'&&name!=null&&name.isNotEmpty?name:null;
      }
      for(final role in ['registrant','administrative','technical']){
        for(final entity in entities){
          if(entity is Map){
            final roles=entity['roles'];
            if(roles is List&&roles.any((x)=>x.toString().toLowerCase()==role)){
              final name=readOrganization(entity);
              if(name!=null)return name;
            }
          }
        }
      }
      for(final entity in entities){
        final name=readOrganization(entity);
        if(name!=null)return name;
      }
    }catch(_){/* Malformed RDAP data is rejected. */}
    return null;
  }

  /// Enriches a bounded batch of Iranian ASNs using RIPE's public RDAP API.
  /// Successful lookups are cached for 30 days; transient HTTP errors retry.
  static Future<int> enrichAsnHolders({int batchSize=_asnHolderBatchSize}) async {
    if(_asnEnriching||batchSize<1)return 0;
    _asnEnriching=true;
    var updated=0;
    try{
      final now=DateTime.now().toUtc();
      final pending=asns.toList()
        ..sort((a,b)=>int.parse(a.substring(2)).compareTo(int.parse(b.substring(2))));
      final queue=pending.where((asn){
        if(_asnHolderNames.containsKey(asn))return false;
        final retryAt=_asnHolderRetryAt[asn];
        if(retryAt!=null&&retryAt.isAfter(now))return false;
        final checked=_asnHolderCheckedAt[asn];
        return checked==null||now.difference(checked)>=_asnHolderRetryInterval;
      }).take(batchSize).toList();
      for(var offset=0;offset<queue.length;offset+=_asnHolderConcurrency){
        final group=queue.skip(offset).take(_asnHolderConcurrency).toList();
        final results=await Future.wait(group.map((asn) async {
          try{
            final response=await _client.get(
              Uri.https('rdap.db.ripe.net','/autnum/'+asn.substring(2)),
              headers:const {'Accept':'application/rdap+json, application/json','User-Agent':'KING-VPN-Iran-ASN-Enrichment/1.0'},
            ).timeout(const Duration(seconds:12));
            if(response.statusCode!=200||response.bodyBytes.isEmpty||response.bodyBytes.length>1024*1024)return <String,Object?>{'asn':asn,'success':false};
            final name=parseRipeAsnHolder(utf8.decode(response.bodyBytes,allowMalformed:false));
            return <String,Object?>{'asn':asn,'name':name,'success':true};
          }catch(_){return <String,Object?>{'asn':asn,'success':false};}
        }));
        for(final result in results){
          if(result==null)continue;
          final asn=result['asn'] as String;
          if(result['success']!=true){_asnHolderRetryAt[asn]=now.add(const Duration(hours:12));continue;}
          _asnHolderRetryAt.remove(asn);
          _asnHolderCheckedAt[asn]=now;
          final name=result['name'] as String?;
          if(name==null||name.isEmpty)continue;
          _asnHolderNames[asn]=name;
          KingIranOperatorRegistry.mergeDiscovered([
            IranOperatorRecord(
              id:'asn_'+asn.substring(2),name:name,aliases:[asn],
              category:'asn_holder',verification:'ripe_rdap_autnum',
              source:'https://rdap.db.ripe.net/autnum/'+asn.substring(2),
            ),
          ]);
          updated++;
        }
      }
      if(queue.isNotEmpty){
        final prefs=await SharedPreferences.getInstance();
        await _save(prefs);
      }
      return updated;
    }finally{_asnEnriching=false;}
  }

  static Map<String,Set<String>> _parseSource(String source,String body){
    if(source.startsWith('discovered:'))return _parseDiscoveredSource(source.split(':')[1],body);
    final result=<String,Set<String>>{
      'domains':<String>{},'resolvers':<String>{},'networks':<String>{},
      'ipv6Networks':<String>{},'asns':<String>{},'organizations':<String>{},
    };
    if(source=='ripe-iran-lir-directory'){
      for(final item in KingIranOperatorRegistry.parseRipeDirectory(body)){
        result['organizations']!.add(jsonEncode(item.toJson()));
      }
    }else if(source=='iran-isp-asn-registry'){
      for(final item in KingIranOperatorRegistry.parseIranIspRegistry(body)){
        result['organizations']!.add(jsonEncode(item.toJson()));
        for(final alias in item.aliases){if(RegExp(r'^AS[0-9]{1,10}
      try{
        final decoded=jsonDecode(body);
        final data=decoded is Map?decoded['data']:null;
        final resources=data is Map?data['resources']:null;
        if(resources is Map){
          final ipv4=resources['ipv4'],ipv6=resources['ipv6'];
          result['asns']!.addAll(parseRipeAsnResourceList(body));
          if(ipv4 is List){for(final value in ipv4){final cidr=value.toString().trim();if(_validCidr(cidr))result['networks']!.add(cidr);}}
          if(ipv6 is List){for(final value in ipv6){final cidr=value.toString().trim();if(_validIpv6Cidr(cidr))result['ipv6Networks']!.add(cidr);}}
        }
      }catch(_){/* Invalid RIPE payload is rejected without replacing last-known-good data. */}
    }else if(source=='iran-ipv6-registered-kaajoosh'||source=='iran-ipv6-routed-kaajoosh'||source=='iran-ipv6-ripe-derived'||source=='iran-ipv6-xylem'){
      result['ipv6Networks']!.addAll(parseCidrFeed(body,ipv6:true));
    }else if(source=='iran-ip-ranges-arastu'){
      result['networks']!.addAll(parseCidrFeed(body));
      result['ipv6Networks']!.addAll(parseCidrFeed(body,ipv6:true));
    }else if(source=='iran-ipv4-registered-kaajoosh'||source=='iran-ipv4-routed-kaajoosh'||source=='iran-ipv4-cidr-mk990'||source=='iran-ipv4-javid-mask'||source=='iran-ipv4-ripe-derived'||source=='iran-ipv4-daily-ripe'||source=='iran-ipv4-xylem'){
      result['networks']!.addAll(parseCidrFeed(body));
    }else if(source=='ir-resolvers'){
      for(final line in const LineSplitter().convert(body)){
        final value=line.trim();
        final ip=InternetAddress.tryParse(value);
        if(ip!=null&&ip.type==InternetAddressType.IPv4)result['resolvers']!.add(ip.address);
      }
    }else if(source=='iran-ip-ranges'){
      result['networks']!.addAll(parseCidrFeed(body));
      result['ipv6Networks']!.addAll(parseCidrFeed(body,ipv6:true));
    }else if(source=='ito-gov-registry'||source=='enamad-registry'||source=='iwmf-directory'){
      for(final line in const LineSplitter().convert(body).skip(1)){
        final cells=_csvCells(line);
        final indices=source=='ito-gov-registry'?[0,1]:source=='enamad-registry'?[2]:[1,2];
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
  static bool _validIpv6Cidr(String value){
    final parts=value.split('/');if(parts.length!=2)return false;
    final ip=InternetAddress.tryParse(parts[0]);
    final prefix=int.tryParse(parts[1]);
    return ip!=null&&ip.type==InternetAddressType.IPv6&&prefix!=null&&prefix>=0&&prefix<=128;
  }
  static Set<String> parseCidrFeed(String input,{bool ipv6=false}){
    final out=<String>{};
    for(final raw in const LineSplitter().convert(input)){
      final line=raw.trim();
      if(line.isEmpty||line.startsWith('#')||line.startsWith('//'))continue;
      for(final item in line.split(',')){
        final value=item.trim();
        if((ipv6?_validIpv6Cidr(value):_validCidr(value)))out.add(value);
      }
      if(out.length>=_maxItems)break;
    }
    return Set.unmodifiable(out);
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
        for(final kind in ['domains','resolvers','networks','ipv6Networks','asns','organizations']){
          final values=value[kind];
          if(values is List)record[kind]=values.map((x)=>x.toString()).toSet();
        }
        _data[key]=record;
        if(value['etag'] is String)_etags[key]=value['etag'];
        if(value['modified'] is String)_modified[key]=value['modified'];
        if(value['updated'] is String){final date=DateTime.tryParse(value['updated']);if(date!=null)_updated[key]=date.toUtc();}
      }
      KingIranOperatorRegistry.restoreDiscovered(decoded['operators']);
      if(decoded['asn_holder_names'] is Map){for(final entry in (decoded['asn_holder_names'] as Map).entries){_asnHolderNames[entry.key.toString()]=entry.value.toString();}}
      if(decoded['asn_holder_checked_at'] is Map){for(final entry in (decoded['asn_holder_checked_at'] as Map).entries){final date=DateTime.tryParse(entry.value.toString());if(date!=null)_asnHolderCheckedAt[entry.key.toString()]=date.toUtc();}}
      if(decoded['asn_holder_retry_at'] is Map){for(final entry in (decoded['asn_holder_retry_at'] as Map).entries){final date=DateTime.tryParse(entry.value.toString());if(date!=null)_asnHolderRetryAt[entry.key.toString()]=date.toUtc();}}
      if(decoded['last_success'] is String)_lastSuccess=DateTime.tryParse(decoded['last_success'])?.toUtc();
      if(decoded['last_discovery'] is String)_lastDiscovery=DateTime.tryParse(decoded['last_discovery'])?.toUtc();
      if(decoded['discovered_sources'] is Map){for(final entry in (decoded['discovered_sources'] as Map).entries){_discoveredSources[entry.key.toString()]=entry.value.toString();}}
    }catch(_){/* Static source lists remain the fallback. */}
  }

  static Future<void> _save(SharedPreferences prefs) async {
    final records=<String,Object?>{};
    for(final key in <String>{...sources.keys,..._discoveredSources.keys}){
      final record=_data[key]??{};
      records[key]={
        'domains':(record['domains']??<String>{}).toList()..sort(),
        'resolvers':(record['resolvers']??<String>{}).toList()..sort(),
        'networks':(record['networks']??<String>{}).toList()..sort(),
        'ipv6Networks':(record['ipv6Networks']??<String>{}).toList()..sort(),
        'asns':(record['asns']??<String>{}).toList()..sort(),
        'organizations':(record['organizations']??<String>{}).toList()..sort(),
        'etag':_etags[key],'modified':_modified[key],'updated':_updated[key]?.toIso8601String(),
      };
    }
    await prefs.setString(_cacheKey,jsonEncode({'version':4,'last_success':_lastSuccess?.toIso8601String(),'last_discovery':_lastDiscovery?.toIso8601String(),'discovered_sources':_discoveredSources,'operators':KingIranOperatorRegistry.exportDiscovered(),'asn_holder_names':_asnHolderNames,'asn_holder_checked_at':_asnHolderCheckedAt.map((key,value)=>MapEntry(key,value.toIso8601String())),'asn_holder_retry_at':_asnHolderRetryAt.map((key,value)=>MapEntry(key,value.toIso8601String())),'sources':records}));
  }
  static void dispose(){_timer?.cancel();_timer=null;_client.close();_initialized=false;}
}
).hasMatch(alias))result['asns']!.add(alias);}
      }
    }
    return result;
  }

  /// Parses the authoritative RIPE country-resource-list ASN array.
  static Set<String> parseRipeAsnResourceList(String body){
    final out=<String>{};
    try{
      final decoded=jsonDecode(body);
      final data=decoded is Map?decoded['data']:null;
      final resources=data is Map?data['resources']:null;
      final values=resources is Map?resources['asn']:null;
      if(values is List){
        for(final value in values){
          final digits=value.toString().trim().replaceFirst(RegExp(r'^[Aa][Ss]'),'');
          if(RegExp(r'^[0-9]{1,10}$').hasMatch(digits))out.add('AS'+digits);
        }
      }
    }catch(_){/* Invalid RIPE data is rejected. */}
    return Set.unmodifiable(out);
  }

  /// Returns the registrant organization name from a RIPE RDAP aut-num object.
  static String? parseRipeAsnHolder(String body){
    try{
      final decoded=jsonDecode(body);
      final entities=decoded is Map?decoded['entities']:null;
      if(entities is! List)return null;
      String? readOrganization(Object? entity){
        if(entity is! Map)return null;
        final vcard=entity['vcardArray'];
        if(vcard is! List||vcard.length<2||vcard[1] is! List)return null;
        String? kind,name;
        for(final field in vcard[1] as List){
          if(field is! List||field.length<4)continue;
          final key=field[0].toString().toLowerCase();
          final value=field[3]?.toString().trim();
          if(key=='kind')kind=value?.toLowerCase();
          if(key=='fn')name=value;
        }
        return kind=='org'&&name!=null&&name.isNotEmpty?name:null;
      }
      for(final role in ['registrant','administrative','technical']){
        for(final entity in entities){
          if(entity is Map){
            final roles=entity['roles'];
            if(roles is List&&roles.any((x)=>x.toString().toLowerCase()==role)){
              final name=readOrganization(entity);
              if(name!=null)return name;
            }
          }
        }
      }
      for(final entity in entities){
        final name=readOrganization(entity);
        if(name!=null)return name;
      }
    }catch(_){/* Malformed RDAP data is rejected. */}
    return null;
  }

  /// Enriches a bounded batch of Iranian ASNs using RIPE's public RDAP API.
  /// Successful lookups are cached for 30 days; transient HTTP errors retry.
  static Future<int> enrichAsnHolders({int batchSize=_asnHolderBatchSize}) async {
    if(_asnEnriching||batchSize<1)return 0;
    _asnEnriching=true;
    var updated=0;
    try{
      final now=DateTime.now().toUtc();
      final pending=asns.toList()
        ..sort((a,b)=>int.parse(a.substring(2)).compareTo(int.parse(b.substring(2))));
      final queue=pending.where((asn){
        if(_asnHolderNames.containsKey(asn))return false;
        final retryAt=_asnHolderRetryAt[asn];
        if(retryAt!=null&&retryAt.isAfter(now))return false;
        final checked=_asnHolderCheckedAt[asn];
        return checked==null||now.difference(checked)>=_asnHolderRetryInterval;
      }).take(batchSize).toList();
      for(var offset=0;offset<queue.length;offset+=_asnHolderConcurrency){
        final group=queue.skip(offset).take(_asnHolderConcurrency).toList();
        final results=await Future.wait(group.map((asn) async {
          try{
            final response=await _client.get(
              Uri.https('rdap.db.ripe.net','/autnum/'+asn.substring(2)),
              headers:const {'Accept':'application/rdap+json, application/json','User-Agent':'KING-VPN-Iran-ASN-Enrichment/1.0'},
            ).timeout(const Duration(seconds:12));
            if(response.statusCode!=200||response.bodyBytes.isEmpty||response.bodyBytes.length>1024*1024)return <String,Object?>{'asn':asn,'success':false};
            final name=parseRipeAsnHolder(utf8.decode(response.bodyBytes,allowMalformed:false));
            return <String,Object?>{'asn':asn,'name':name,'success':true};
          }catch(_){return <String,Object?>{'asn':asn,'success':false};}
        }));
        for(final result in results){
          if(result==null)continue;
          final asn=result['asn'] as String;
          if(result['success']!=true){_asnHolderRetryAt[asn]=now.add(const Duration(hours:12));continue;}
          _asnHolderRetryAt.remove(asn);
          _asnHolderCheckedAt[asn]=now;
          final name=result['name'] as String?;
          if(name==null||name.isEmpty)continue;
          _asnHolderNames[asn]=name;
          KingIranOperatorRegistry.mergeDiscovered([
            IranOperatorRecord(
              id:'asn_'+asn.substring(2),name:name,aliases:[asn],
              category:'asn_holder',verification:'ripe_rdap_autnum',
              source:'https://rdap.db.ripe.net/autnum/'+asn.substring(2),
            ),
          ]);
          updated++;
        }
      }
      if(queue.isNotEmpty){
        final prefs=await SharedPreferences.getInstance();
        await _save(prefs);
      }
      return updated;
    }finally{_asnEnriching=false;}
  }

  static Map<String,Set<String>> _parseSource(String source,String body){
    if(source.startsWith('discovered:'))return _parseDiscoveredSource(source.split(':')[1],body);
    final result=<String,Set<String>>{
      'domains':<String>{},'resolvers':<String>{},'networks':<String>{},
      'ipv6Networks':<String>{},'asns':<String>{},'organizations':<String>{},
    };
    if(source=='ripe-iran-lir-directory'){
      for(final item in KingIranOperatorRegistry.parseRipeDirectory(body)){
        result['organizations']!.add(jsonEncode(item.toJson()));
      }
    }else if(source=='ripe-country-resource-list'){
      try{
        final decoded=jsonDecode(body);
        final data=decoded is Map?decoded['data']:null;
        final resources=data is Map?data['resources']:null;
        if(resources is Map){
          final ipv4=resources['ipv4'],ipv6=resources['ipv6'];
          result['asns']!.addAll(parseRipeAsnResourceList(body));
          if(ipv4 is List){for(final value in ipv4){final cidr=value.toString().trim();if(_validCidr(cidr))result['networks']!.add(cidr);}}
          if(ipv6 is List){for(final value in ipv6){final cidr=value.toString().trim();if(_validIpv6Cidr(cidr))result['ipv6Networks']!.add(cidr);}}
        }
      }catch(_){/* Invalid RIPE payload is rejected without replacing last-known-good data. */}
    }else if(source=='iran-ipv6-ripe-derived'||source=='iran-ipv6-xylem'){
      result['ipv6Networks']!.addAll(parseCidrFeed(body,ipv6:true));
    }else if(source=='iran-ip-ranges-arastu'){
      result['networks']!.addAll(parseCidrFeed(body));
      result['ipv6Networks']!.addAll(parseCidrFeed(body,ipv6:true));
    }else if(source=='iran-ipv4-ripe-derived'||source=='iran-ipv4-daily-ripe'||source=='iran-ipv4-xylem'){
      result['networks']!.addAll(parseCidrFeed(body));
    }else if(source=='ir-resolvers'){
      for(final line in const LineSplitter().convert(body)){
        final value=line.trim();
        final ip=InternetAddress.tryParse(value);
        if(ip!=null&&ip.type==InternetAddressType.IPv4)result['resolvers']!.add(ip.address);
      }
    }else if(source=='iran-ip-ranges'){
      result['networks']!.addAll(parseCidrFeed(body));
      result['ipv6Networks']!.addAll(parseCidrFeed(body,ipv6:true));
    }else if(source=='ito-gov-registry'||source=='enamad-registry'||source=='iwmf-directory'){
      for(final line in const LineSplitter().convert(body).skip(1)){
        final cells=_csvCells(line);
        final indices=source=='ito-gov-registry'?[0,1]:source=='enamad-registry'?[2]:[1,2];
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
  static bool _validIpv6Cidr(String value){
    final parts=value.split('/');if(parts.length!=2)return false;
    final ip=InternetAddress.tryParse(parts[0]);
    final prefix=int.tryParse(parts[1]);
    return ip!=null&&ip.type==InternetAddressType.IPv6&&prefix!=null&&prefix>=0&&prefix<=128;
  }
  static Set<String> parseCidrFeed(String input,{bool ipv6=false}){
    final out=<String>{};
    for(final raw in const LineSplitter().convert(input)){
      final line=raw.trim();
      if(line.isEmpty||line.startsWith('#')||line.startsWith('//'))continue;
      for(final item in line.split(',')){
        final value=item.trim();
        if((ipv6?_validIpv6Cidr(value):_validCidr(value)))out.add(value);
      }
      if(out.length>=_maxItems)break;
    }
    return Set.unmodifiable(out);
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
        for(final kind in ['domains','resolvers','networks','ipv6Networks','asns','organizations']){
          final values=value[kind];
          if(values is List)record[kind]=values.map((x)=>x.toString()).toSet();
        }
        _data[key]=record;
        if(value['etag'] is String)_etags[key]=value['etag'];
        if(value['modified'] is String)_modified[key]=value['modified'];
        if(value['updated'] is String){final date=DateTime.tryParse(value['updated']);if(date!=null)_updated[key]=date.toUtc();}
      }
      KingIranOperatorRegistry.restoreDiscovered(decoded['operators']);
      if(decoded['asn_holder_names'] is Map){for(final entry in (decoded['asn_holder_names'] as Map).entries){_asnHolderNames[entry.key.toString()]=entry.value.toString();}}
      if(decoded['asn_holder_checked_at'] is Map){for(final entry in (decoded['asn_holder_checked_at'] as Map).entries){final date=DateTime.tryParse(entry.value.toString());if(date!=null)_asnHolderCheckedAt[entry.key.toString()]=date.toUtc();}}
      if(decoded['asn_holder_retry_at'] is Map){for(final entry in (decoded['asn_holder_retry_at'] as Map).entries){final date=DateTime.tryParse(entry.value.toString());if(date!=null)_asnHolderRetryAt[entry.key.toString()]=date.toUtc();}}
      if(decoded['last_success'] is String)_lastSuccess=DateTime.tryParse(decoded['last_success'])?.toUtc();
      if(decoded['last_discovery'] is String)_lastDiscovery=DateTime.tryParse(decoded['last_discovery'])?.toUtc();
      if(decoded['discovered_sources'] is Map){for(final entry in (decoded['discovered_sources'] as Map).entries){_discoveredSources[entry.key.toString()]=entry.value.toString();}}
    }catch(_){/* Static source lists remain the fallback. */}
  }

  static Future<void> _save(SharedPreferences prefs) async {
    final records=<String,Object?>{};
    for(final key in <String>{...sources.keys,..._discoveredSources.keys}){
      final record=_data[key]??{};
      records[key]={
        'domains':(record['domains']??<String>{}).toList()..sort(),
        'resolvers':(record['resolvers']??<String>{}).toList()..sort(),
        'networks':(record['networks']??<String>{}).toList()..sort(),
        'ipv6Networks':(record['ipv6Networks']??<String>{}).toList()..sort(),
        'asns':(record['asns']??<String>{}).toList()..sort(),
        'organizations':(record['organizations']??<String>{}).toList()..sort(),
        'etag':_etags[key],'modified':_modified[key],'updated':_updated[key]?.toIso8601String(),
      };
    }
    await prefs.setString(_cacheKey,jsonEncode({'version':4,'last_success':_lastSuccess?.toIso8601String(),'last_discovery':_lastDiscovery?.toIso8601String(),'discovered_sources':_discoveredSources,'operators':KingIranOperatorRegistry.exportDiscovered(),'asn_holder_names':_asnHolderNames,'asn_holder_checked_at':_asnHolderCheckedAt.map((key,value)=>MapEntry(key,value.toIso8601String())),'asn_holder_retry_at':_asnHolderRetryAt.map((key,value)=>MapEntry(key,value.toIso8601String())),'sources':records}));
  }
  static void dispose(){_timer?.cancel();_timer=null;_client.close();_initialized=false;}
}
).hasMatch(alias))result['asns']!.add(alias);}
      }
    }else if(source=='datacentermap-iran-directory'){
      for(final item in KingIranOperatorRegistry.parseDataCenterMapDirectory(body)){
        result['organizations']!.add(jsonEncode(item.toJson()));
      }
    }else if(source=='ripe-country-resource-list'){
      try{
        final decoded=jsonDecode(body);
        final data=decoded is Map?decoded['data']:null;
        final resources=data is Map?data['resources']:null;
        if(resources is Map){
          final ipv4=resources['ipv4'],ipv6=resources['ipv6'];
          result['asns']!.addAll(parseRipeAsnResourceList(body));
          if(ipv4 is List){for(final value in ipv4){final cidr=value.toString().trim();if(_validCidr(cidr))result['networks']!.add(cidr);}}
          if(ipv6 is List){for(final value in ipv6){final cidr=value.toString().trim();if(_validIpv6Cidr(cidr))result['ipv6Networks']!.add(cidr);}}
        }
      }catch(_){/* Invalid RIPE payload is rejected without replacing last-known-good data. */}
    }else if(source=='iran-ipv6-ripe-derived'||source=='iran-ipv6-xylem'){
      result['ipv6Networks']!.addAll(parseCidrFeed(body,ipv6:true));
    }else if(source=='iran-ip-ranges-arastu'){
      result['networks']!.addAll(parseCidrFeed(body));
      result['ipv6Networks']!.addAll(parseCidrFeed(body,ipv6:true));
    }else if(source=='iran-ipv4-ripe-derived'||source=='iran-ipv4-daily-ripe'||source=='iran-ipv4-xylem'){
      result['networks']!.addAll(parseCidrFeed(body));
    }else if(source=='ir-resolvers'){
      for(final line in const LineSplitter().convert(body)){
        final value=line.trim();
        final ip=InternetAddress.tryParse(value);
        if(ip!=null&&ip.type==InternetAddressType.IPv4)result['resolvers']!.add(ip.address);
      }
    }else if(source=='iran-ip-ranges'){
      result['networks']!.addAll(parseCidrFeed(body));
      result['ipv6Networks']!.addAll(parseCidrFeed(body,ipv6:true));
    }else if(source=='ito-gov-registry'||source=='enamad-registry'||source=='iwmf-directory'){
      for(final line in const LineSplitter().convert(body).skip(1)){
        final cells=_csvCells(line);
        final indices=source=='ito-gov-registry'?[0,1]:source=='enamad-registry'?[2]:[1,2];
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
  static bool _validIpv6Cidr(String value){
    final parts=value.split('/');if(parts.length!=2)return false;
    final ip=InternetAddress.tryParse(parts[0]);
    final prefix=int.tryParse(parts[1]);
    return ip!=null&&ip.type==InternetAddressType.IPv6&&prefix!=null&&prefix>=0&&prefix<=128;
  }
  static Set<String> parseCidrFeed(String input,{bool ipv6=false}){
    final out=<String>{};
    for(final raw in const LineSplitter().convert(input)){
      final line=raw.trim();
      if(line.isEmpty||line.startsWith('#')||line.startsWith('//'))continue;
      for(final item in line.split(',')){
        final value=item.trim();
        if((ipv6?_validIpv6Cidr(value):_validCidr(value)))out.add(value);
      }
      if(out.length>=_maxItems)break;
    }
    return Set.unmodifiable(out);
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
        for(final kind in ['domains','resolvers','networks','ipv6Networks','asns','organizations']){
          final values=value[kind];
          if(values is List)record[kind]=values.map((x)=>x.toString()).toSet();
        }
        _data[key]=record;
        if(value['etag'] is String)_etags[key]=value['etag'];
        if(value['modified'] is String)_modified[key]=value['modified'];
        if(value['updated'] is String){final date=DateTime.tryParse(value['updated']);if(date!=null)_updated[key]=date.toUtc();}
      }
      KingIranOperatorRegistry.restoreDiscovered(decoded['operators']);
      if(decoded['asn_holder_names'] is Map){for(final entry in (decoded['asn_holder_names'] as Map).entries){_asnHolderNames[entry.key.toString()]=entry.value.toString();}}
      if(decoded['asn_holder_checked_at'] is Map){for(final entry in (decoded['asn_holder_checked_at'] as Map).entries){final date=DateTime.tryParse(entry.value.toString());if(date!=null)_asnHolderCheckedAt[entry.key.toString()]=date.toUtc();}}
      if(decoded['asn_holder_retry_at'] is Map){for(final entry in (decoded['asn_holder_retry_at'] as Map).entries){final date=DateTime.tryParse(entry.value.toString());if(date!=null)_asnHolderRetryAt[entry.key.toString()]=date.toUtc();}}
      if(decoded['last_success'] is String)_lastSuccess=DateTime.tryParse(decoded['last_success'])?.toUtc();
      if(decoded['last_discovery'] is String)_lastDiscovery=DateTime.tryParse(decoded['last_discovery'])?.toUtc();
      if(decoded['discovered_sources'] is Map){for(final entry in (decoded['discovered_sources'] as Map).entries){_discoveredSources[entry.key.toString()]=entry.value.toString();}}
    }catch(_){/* Static source lists remain the fallback. */}
  }

  static Future<void> _save(SharedPreferences prefs) async {
    final records=<String,Object?>{};
    for(final key in <String>{...sources.keys,..._discoveredSources.keys}){
      final record=_data[key]??{};
      records[key]={
        'domains':(record['domains']??<String>{}).toList()..sort(),
        'resolvers':(record['resolvers']??<String>{}).toList()..sort(),
        'networks':(record['networks']??<String>{}).toList()..sort(),
        'ipv6Networks':(record['ipv6Networks']??<String>{}).toList()..sort(),
        'asns':(record['asns']??<String>{}).toList()..sort(),
        'organizations':(record['organizations']??<String>{}).toList()..sort(),
        'etag':_etags[key],'modified':_modified[key],'updated':_updated[key]?.toIso8601String(),
      };
    }
    await prefs.setString(_cacheKey,jsonEncode({'version':4,'last_success':_lastSuccess?.toIso8601String(),'last_discovery':_lastDiscovery?.toIso8601String(),'discovered_sources':_discoveredSources,'operators':KingIranOperatorRegistry.exportDiscovered(),'asn_holder_names':_asnHolderNames,'asn_holder_checked_at':_asnHolderCheckedAt.map((key,value)=>MapEntry(key,value.toIso8601String())),'asn_holder_retry_at':_asnHolderRetryAt.map((key,value)=>MapEntry(key,value.toIso8601String())),'sources':records}));
  }
  static void dispose(){_timer?.cancel();_timer=null;_client.close();_initialized=false;}
}
).hasMatch(alias))result['asns']!.add(alias);}
      }
    }
    return result;
  }

  /// Parses the authoritative RIPE country-resource-list ASN array.
  static Set<String> parseRipeAsnResourceList(String body){
    final out=<String>{};
    try{
      final decoded=jsonDecode(body);
      final data=decoded is Map?decoded['data']:null;
      final resources=data is Map?data['resources']:null;
      final values=resources is Map?resources['asn']:null;
      if(values is List){
        for(final value in values){
          final digits=value.toString().trim().replaceFirst(RegExp(r'^[Aa][Ss]'),'');
          if(RegExp(r'^[0-9]{1,10}$').hasMatch(digits))out.add('AS'+digits);
        }
      }
    }catch(_){/* Invalid RIPE data is rejected. */}
    return Set.unmodifiable(out);
  }

  /// Returns the registrant organization name from a RIPE RDAP aut-num object.
  static String? parseRipeAsnHolder(String body){
    try{
      final decoded=jsonDecode(body);
      final entities=decoded is Map?decoded['entities']:null;
      if(entities is! List)return null;
      String? readOrganization(Object? entity){
        if(entity is! Map)return null;
        final vcard=entity['vcardArray'];
        if(vcard is! List||vcard.length<2||vcard[1] is! List)return null;
        String? kind,name;
        for(final field in vcard[1] as List){
          if(field is! List||field.length<4)continue;
          final key=field[0].toString().toLowerCase();
          final value=field[3]?.toString().trim();
          if(key=='kind')kind=value?.toLowerCase();
          if(key=='fn')name=value;
        }
        return kind=='org'&&name!=null&&name.isNotEmpty?name:null;
      }
      for(final role in ['registrant','administrative','technical']){
        for(final entity in entities){
          if(entity is Map){
            final roles=entity['roles'];
            if(roles is List&&roles.any((x)=>x.toString().toLowerCase()==role)){
              final name=readOrganization(entity);
              if(name!=null)return name;
            }
          }
        }
      }
      for(final entity in entities){
        final name=readOrganization(entity);
        if(name!=null)return name;
      }
    }catch(_){/* Malformed RDAP data is rejected. */}
    return null;
  }

  /// Enriches a bounded batch of Iranian ASNs using RIPE's public RDAP API.
  /// Successful lookups are cached for 30 days; transient HTTP errors retry.
  static Future<int> enrichAsnHolders({int batchSize=_asnHolderBatchSize}) async {
    if(_asnEnriching||batchSize<1)return 0;
    _asnEnriching=true;
    var updated=0;
    try{
      final now=DateTime.now().toUtc();
      final pending=asns.toList()
        ..sort((a,b)=>int.parse(a.substring(2)).compareTo(int.parse(b.substring(2))));
      final queue=pending.where((asn){
        if(_asnHolderNames.containsKey(asn))return false;
        final retryAt=_asnHolderRetryAt[asn];
        if(retryAt!=null&&retryAt.isAfter(now))return false;
        final checked=_asnHolderCheckedAt[asn];
        return checked==null||now.difference(checked)>=_asnHolderRetryInterval;
      }).take(batchSize).toList();
      for(var offset=0;offset<queue.length;offset+=_asnHolderConcurrency){
        final group=queue.skip(offset).take(_asnHolderConcurrency).toList();
        final results=await Future.wait(group.map((asn) async {
          try{
            final response=await _client.get(
              Uri.https('rdap.db.ripe.net','/autnum/'+asn.substring(2)),
              headers:const {'Accept':'application/rdap+json, application/json','User-Agent':'KING-VPN-Iran-ASN-Enrichment/1.0'},
            ).timeout(const Duration(seconds:12));
            if(response.statusCode!=200||response.bodyBytes.isEmpty||response.bodyBytes.length>1024*1024)return <String,Object?>{'asn':asn,'success':false};
            final name=parseRipeAsnHolder(utf8.decode(response.bodyBytes,allowMalformed:false));
            return <String,Object?>{'asn':asn,'name':name,'success':true};
          }catch(_){return <String,Object?>{'asn':asn,'success':false};}
        }));
        for(final result in results){
          if(result==null)continue;
          final asn=result['asn'] as String;
          if(result['success']!=true){_asnHolderRetryAt[asn]=now.add(const Duration(hours:12));continue;}
          _asnHolderRetryAt.remove(asn);
          _asnHolderCheckedAt[asn]=now;
          final name=result['name'] as String?;
          if(name==null||name.isEmpty)continue;
          _asnHolderNames[asn]=name;
          KingIranOperatorRegistry.mergeDiscovered([
            IranOperatorRecord(
              id:'asn_'+asn.substring(2),name:name,aliases:[asn],
              category:'asn_holder',verification:'ripe_rdap_autnum',
              source:'https://rdap.db.ripe.net/autnum/'+asn.substring(2),
            ),
          ]);
          updated++;
        }
      }
      if(queue.isNotEmpty){
        final prefs=await SharedPreferences.getInstance();
        await _save(prefs);
      }
      return updated;
    }finally{_asnEnriching=false;}
  }

  static Map<String,Set<String>> _parseSource(String source,String body){
    if(source.startsWith('discovered:'))return _parseDiscoveredSource(source.split(':')[1],body);
    final result=<String,Set<String>>{
      'domains':<String>{},'resolvers':<String>{},'networks':<String>{},
      'ipv6Networks':<String>{},'asns':<String>{},'organizations':<String>{},
    };
    if(source=='ripe-iran-lir-directory'){
      for(final item in KingIranOperatorRegistry.parseRipeDirectory(body)){
        result['organizations']!.add(jsonEncode(item.toJson()));
      }
    }else if(source=='ripe-country-resource-list'){
      try{
        final decoded=jsonDecode(body);
        final data=decoded is Map?decoded['data']:null;
        final resources=data is Map?data['resources']:null;
        if(resources is Map){
          final ipv4=resources['ipv4'],ipv6=resources['ipv6'];
          result['asns']!.addAll(parseRipeAsnResourceList(body));
          if(ipv4 is List){for(final value in ipv4){final cidr=value.toString().trim();if(_validCidr(cidr))result['networks']!.add(cidr);}}
          if(ipv6 is List){for(final value in ipv6){final cidr=value.toString().trim();if(_validIpv6Cidr(cidr))result['ipv6Networks']!.add(cidr);}}
        }
      }catch(_){/* Invalid RIPE payload is rejected without replacing last-known-good data. */}
    }else if(source=='iran-ipv6-ripe-derived'||source=='iran-ipv6-xylem'){
      result['ipv6Networks']!.addAll(parseCidrFeed(body,ipv6:true));
    }else if(source=='iran-ip-ranges-arastu'){
      result['networks']!.addAll(parseCidrFeed(body));
      result['ipv6Networks']!.addAll(parseCidrFeed(body,ipv6:true));
    }else if(source=='iran-ipv4-ripe-derived'||source=='iran-ipv4-daily-ripe'||source=='iran-ipv4-xylem'){
      result['networks']!.addAll(parseCidrFeed(body));
    }else if(source=='ir-resolvers'){
      for(final line in const LineSplitter().convert(body)){
        final value=line.trim();
        final ip=InternetAddress.tryParse(value);
        if(ip!=null&&ip.type==InternetAddressType.IPv4)result['resolvers']!.add(ip.address);
      }
    }else if(source=='iran-ip-ranges'){
      result['networks']!.addAll(parseCidrFeed(body));
      result['ipv6Networks']!.addAll(parseCidrFeed(body,ipv6:true));
    }else if(source=='ito-gov-registry'||source=='enamad-registry'||source=='iwmf-directory'){
      for(final line in const LineSplitter().convert(body).skip(1)){
        final cells=_csvCells(line);
        final indices=source=='ito-gov-registry'?[0,1]:source=='enamad-registry'?[2]:[1,2];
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
  static bool _validIpv6Cidr(String value){
    final parts=value.split('/');if(parts.length!=2)return false;
    final ip=InternetAddress.tryParse(parts[0]);
    final prefix=int.tryParse(parts[1]);
    return ip!=null&&ip.type==InternetAddressType.IPv6&&prefix!=null&&prefix>=0&&prefix<=128;
  }
  static Set<String> parseCidrFeed(String input,{bool ipv6=false}){
    final out=<String>{};
    for(final raw in const LineSplitter().convert(input)){
      final line=raw.trim();
      if(line.isEmpty||line.startsWith('#')||line.startsWith('//'))continue;
      for(final item in line.split(',')){
        final value=item.trim();
        if((ipv6?_validIpv6Cidr(value):_validCidr(value)))out.add(value);
      }
      if(out.length>=_maxItems)break;
    }
    return Set.unmodifiable(out);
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
        for(final kind in ['domains','resolvers','networks','ipv6Networks','asns','organizations']){
          final values=value[kind];
          if(values is List)record[kind]=values.map((x)=>x.toString()).toSet();
        }
        _data[key]=record;
        if(value['etag'] is String)_etags[key]=value['etag'];
        if(value['modified'] is String)_modified[key]=value['modified'];
        if(value['updated'] is String){final date=DateTime.tryParse(value['updated']);if(date!=null)_updated[key]=date.toUtc();}
      }
      KingIranOperatorRegistry.restoreDiscovered(decoded['operators']);
      if(decoded['asn_holder_names'] is Map){for(final entry in (decoded['asn_holder_names'] as Map).entries){_asnHolderNames[entry.key.toString()]=entry.value.toString();}}
      if(decoded['asn_holder_checked_at'] is Map){for(final entry in (decoded['asn_holder_checked_at'] as Map).entries){final date=DateTime.tryParse(entry.value.toString());if(date!=null)_asnHolderCheckedAt[entry.key.toString()]=date.toUtc();}}
      if(decoded['asn_holder_retry_at'] is Map){for(final entry in (decoded['asn_holder_retry_at'] as Map).entries){final date=DateTime.tryParse(entry.value.toString());if(date!=null)_asnHolderRetryAt[entry.key.toString()]=date.toUtc();}}
      if(decoded['last_success'] is String)_lastSuccess=DateTime.tryParse(decoded['last_success'])?.toUtc();
      if(decoded['last_discovery'] is String)_lastDiscovery=DateTime.tryParse(decoded['last_discovery'])?.toUtc();
      if(decoded['discovered_sources'] is Map){for(final entry in (decoded['discovered_sources'] as Map).entries){_discoveredSources[entry.key.toString()]=entry.value.toString();}}
    }catch(_){/* Static source lists remain the fallback. */}
  }

  static Future<void> _save(SharedPreferences prefs) async {
    final records=<String,Object?>{};
    for(final key in <String>{...sources.keys,..._discoveredSources.keys}){
      final record=_data[key]??{};
      records[key]={
        'domains':(record['domains']??<String>{}).toList()..sort(),
        'resolvers':(record['resolvers']??<String>{}).toList()..sort(),
        'networks':(record['networks']??<String>{}).toList()..sort(),
        'ipv6Networks':(record['ipv6Networks']??<String>{}).toList()..sort(),
        'asns':(record['asns']??<String>{}).toList()..sort(),
        'organizations':(record['organizations']??<String>{}).toList()..sort(),
        'etag':_etags[key],'modified':_modified[key],'updated':_updated[key]?.toIso8601String(),
      };
    }
    await prefs.setString(_cacheKey,jsonEncode({'version':4,'last_success':_lastSuccess?.toIso8601String(),'last_discovery':_lastDiscovery?.toIso8601String(),'discovered_sources':_discoveredSources,'operators':KingIranOperatorRegistry.exportDiscovered(),'asn_holder_names':_asnHolderNames,'asn_holder_checked_at':_asnHolderCheckedAt.map((key,value)=>MapEntry(key,value.toIso8601String())),'asn_holder_retry_at':_asnHolderRetryAt.map((key,value)=>MapEntry(key,value.toIso8601String())),'sources':records}));
  }
  static void dispose(){_timer?.cancel();_timer=null;_client.close();_initialized=false;}
}
