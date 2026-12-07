import 'package:flutter_test/flutter_test.dart';
import 'package:king_vpn/king_connection_source_mode.dart';
void main(){
 group('four connection source modes',(){
  test('required stable order',()=>expect(KingConnectionSourceMode.values,[
   KingConnectionSourceMode.online,KingConnectionSourceMode.offline,
   KingConnectionSourceMode.personalServer,KingConnectionSourceMode.personalFolderDiscovery]));
  test('each mode has an isolated source route',(){
   final o=KingConnectionSourceSelection(KingConnectionSourceMode.online);
   expect(o.mayFetchPublicSources,isTrue);expect(o.mayReadOfflineStore,isFalse);
   expect(o.mayUseSinglePersonalProfile,isFalse);expect(o.mayDiscoverPersonalFolder,isFalse);
   final f=KingConnectionSourceSelection(KingConnectionSourceMode.offline);
   expect(f.mayFetchPublicSources,isFalse);expect(f.mayReadOfflineStore,isTrue);
   final p=KingConnectionSourceSelection(KingConnectionSourceMode.personalServer);
   expect(p.mayUseSinglePersonalProfile,isTrue);expect(p.mayDiscoverPersonalFolder,isFalse);
   final d=KingConnectionSourceSelection(KingConnectionSourceMode.personalFolderDiscovery);
   expect(d.mayUseSinglePersonalProfile,isFalse);expect(d.mayDiscoverPersonalFolder,isTrue);
  });
  test('empty source route reports an error and never falls back',(){
   for(final m in KingConnectionSourceMode.values){expect(KingConnectionSourceSelection(m).validate(
    hasOnlineSources:false,hasOfflineProfiles:false,hasPersonalServer:false,hasPersonalFolderProfiles:false),isNotNull);}
   expect(KingConnectionSourceSelection(KingConnectionSourceMode.personalServer).validate(
    hasOnlineSources:true,hasOfflineProfiles:true,hasPersonalServer:false,hasPersonalFolderProfiles:true),
    'NO_PERSONAL_SERVER');
  });
  test('parser rejects unknown routes',(){
   expect(KingConnectionSourceModeRules.parse('online'),KingConnectionSourceMode.online);
   expect(KingConnectionSourceModeRules.parse('personalFolderDiscovery'),KingConnectionSourceMode.personalFolderDiscovery);
   expect(KingConnectionSourceModeRules.parse('mystery'),isNull);
  });
 });
}