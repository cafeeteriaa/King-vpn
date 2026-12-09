enum KingConnectionSourceMode { online, offline, personalServer, personalFolderDiscovery }
extension KingConnectionSourceModeRules on KingConnectionSourceMode {
  String get storageKey=>'king_connection_source_mode_v1';
  bool get requiresOnlineSources=>this==KingConnectionSourceMode.online;
  bool get usesOfflineSources=>this==KingConnectionSourceMode.offline;
  bool get usesSinglePersonalServer=>this==KingConnectionSourceMode.personalServer;
  bool get discoversPersonalFolder=>this==KingConnectionSourceMode.personalFolderDiscovery;
  static KingConnectionSourceMode? parse(String? value){
    for(final mode in KingConnectionSourceMode.values){if(mode.name==value)return mode;}return null;
  }
}
class KingConnectionSourceSelection {
  const KingConnectionSourceSelection(this.mode);
  final KingConnectionSourceMode mode;
  bool get mayFetchPublicSources=>mode.requiresOnlineSources;
  bool get mayReadOfflineStore=>mode.usesOfflineSources;
  bool get mayUseSinglePersonalProfile=>mode.usesSinglePersonalServer;
  bool get mayDiscoverPersonalFolder=>mode.discoversPersonalFolder;
  String? validate({required bool hasOnlineSources,required bool hasOfflineProfiles,
    required bool hasPersonalServer,required bool hasPersonalFolderProfiles})=>switch(mode){
    KingConnectionSourceMode.online=>hasOnlineSources?null:'NO_ONLINE_SOURCES',
    KingConnectionSourceMode.offline=>hasOfflineProfiles?null:'NO_OFFLINE_PROFILES',
    KingConnectionSourceMode.personalServer=>hasPersonalServer?null:'NO_PERSONAL_SERVER',
    KingConnectionSourceMode.personalFolderDiscovery=>hasPersonalFolderProfiles?null:'NO_PERSONAL_FOLDER_PROFILES',
  };
}