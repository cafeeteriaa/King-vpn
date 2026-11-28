import 'king_protocol_sources.dart';
import 'king_protocol_adapters.dart';

class KingProxySourceCatalog {
  static List<KingProtocolServerSource> get online =>
      List<KingProtocolServerSource>.unmodifiable(KingProtocolServerSourceCatalog.xrayFeeds());

  static List<KingProtocolServerSource> forXray() =>
      List<KingProtocolServerSource>.unmodifiable(KingProtocolServerSourceCatalog.xrayFeeds());
}
