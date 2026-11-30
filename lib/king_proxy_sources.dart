import 'king_protocol_sources.dart';

/// Backward-compatible facade for the legacy Xray subscription API.
///
/// The canonical source catalog owns the definitions. Cache its immutable
/// snapshot here so repeated reads do not regenerate fifty source descriptors.
class KingProxySourceCatalog {
  KingProxySourceCatalog._();

  static final List<KingProtocolServerSource> _xraySources =
      KingProtocolServerSourceCatalog.xrayFeeds();

  static List<KingProtocolServerSource> get online => _xraySources;

  static List<KingProtocolServerSource> forXray() => _xraySources;
}
