import 'king_auto_switch.dart';
import 'king_engine_sources.dart';

/// The four owner-facing connection-source routes, in their required UI order.
enum KingConnectionSourceMode {
  online,
  offline,
  personalServer,
  personalFolderDiscovery,
}

extension KingConnectionSourceModeLabels on KingConnectionSourceMode {
  String get persianLabel => switch (this) {
        KingConnectionSourceMode.online => 'آنلاین — منابع آنلاین',
        KingConnectionSourceMode.offline => 'آفلاین — منابع ذخیره‌شده',
        KingConnectionSourceMode.personalServer => 'سرور شخصی',
        KingConnectionSourceMode.personalFolderDiscovery =>
          'کشف سرورهای داخل پوشه شخصی',
      };

  int get displayOrder => index;
}

/// A source-selection result deliberately separates source discovery from
/// connection/runtime verification. Selecting or parsing a profile never
/// means that a VPN tunnel has started or passed traffic.
class KingConnectionSourceSelection {
  const KingConnectionSourceSelection({
    required this.mode,
    required this.engineId,
    this.onlineSources = const <KingEngineServerSource>[],
    this.profiles = const <KingServerProfile>[],
    this.offlineImportKinds = const <KingOfflineImportKind>[],
    this.failures = const <KingServerSourceFailure>[],
  });

  final KingConnectionSourceMode mode;
  final String engineId;
  final List<KingEngineServerSource> onlineSources;
  final List<KingServerProfile> profiles;
  final List<KingOfflineImportKind> offlineImportKinds;
  final List<KingServerSourceFailure> failures;

  bool get hasSelectableItems =>
      onlineSources.isNotEmpty ||
      profiles.isNotEmpty ||
      offlineImportKinds.isNotEmpty;
}

/// Routes each of the four source modes without silently falling back to
/// another mode. The selector uses the existing engine catalog and parser;
/// it does not add a VPN core or claim that a profile is runtime-capable.
class KingConnectionSourceSelector {
  KingConnectionSourceSelector({
    KingServerPayloadParser? parser,
  }) : _parser = parser ?? KingServerPayloadParser();

  final KingServerPayloadParser _parser;

  static const modes = KingConnectionSourceMode.values;

  List<KingOfflineImportKind> _offlineKindsForEngine(String engineId) {
    const common = <KingOfflineImportKind>[
      KingOfflineImportKind.androidDocumentPicker,
      KingOfflineImportKind.localFile,
      KingOfflineImportKind.clipboardText,
      KingOfflineImportKind.qrCode,
      KingOfflineImportKind.manualShareLink,
      KingOfflineImportKind.base64Subscription,
    ];
    final supported = switch (engineId) {
      KingEngineId.xray => <KingOfflineImportKind>[
          ...common,
          KingOfflineImportKind.singBoxJson,
          KingOfflineImportKind.xrayJson,
        ],
      KingEngineId.singBox => <KingOfflineImportKind>[
          ...common,
          KingOfflineImportKind.singBoxJson,
        ],
      KingEngineId.hysteria2 => <KingOfflineImportKind>[
          ...common,
          KingOfflineImportKind.singBoxJson,
        ],
      KingEngineId.shadowsocks => <KingOfflineImportKind>[
          ...common,
          KingOfflineImportKind.singBoxJson,
          KingOfflineImportKind.shadowsocksUri,
        ],
      KingEngineId.wireGuard => <KingOfflineImportKind>[
          ...common,
          KingOfflineImportKind.wireGuardConf,
        ],
      KingEngineId.amneziaWg => <KingOfflineImportKind>[
          ...common,
          KingOfflineImportKind.wireGuardConf,
          KingOfflineImportKind.amneziaWgConf,
        ],
      KingEngineId.openVpn => <KingOfflineImportKind>[
          ...common,
          KingOfflineImportKind.openVpnOvpn,
        ],
      KingEngineId.openConnect => <KingOfflineImportKind>[
          ...common,
          KingOfflineImportKind.openConnectUrl,
        ],
      KingEngineId.nthLink => <KingOfflineImportKind>[
          ...common,
          KingOfflineImportKind.providerProfile,
        ],
      _ => <KingOfflineImportKind>[],
    };
    return List.unmodifiable(supported);
  }

  KingConnectionSourceSelection select({
    required KingConnectionSourceMode mode,
    required String engineId,
    String? personalServer,
    Iterable<String> personalFolderEntries = const <String>[],
  }) {
    switch (mode) {
      case KingConnectionSourceMode.online:
        return KingConnectionSourceSelection(
          mode: mode,
          engineId: engineId,
          onlineSources: List.unmodifiable(
            KingEngineServerSourceCatalog.forEngine(engineId),
          ),
          failures: KingEngineServerSourceCatalog.forEngine(engineId).isEmpty
              ? [
                  KingServerSourceFailure(
                    sourceId: 'online-catalog',
                    message: 'No online source is registered for the selected engine.',
                  ),
                ]
              : const [],
        );
      case KingConnectionSourceMode.offline:
        return KingConnectionSourceSelection(
          mode: mode,
          engineId: engineId,
          offlineImportKinds: _offlineKindsForEngine(engineId),
          failures: _offlineKindsForEngine(engineId).isEmpty
              ? [
                  KingServerSourceFailure(
                    sourceId: 'offline-import',
                    message: 'No offline import adapter is registered for the selected engine.',
                  ),
                ]
              : const [],
        );
      case KingConnectionSourceMode.personalServer:
        final raw = personalServer?.trim() ?? '';
        if (raw.isEmpty) {
          return KingConnectionSourceSelection(
            mode: mode,
            engineId: engineId,
            failures: const [
              KingServerSourceFailure(
                sourceId: 'personal-server',
                message: 'No personal server configuration was supplied.',
              ),
            ],
          );
        }
        final parsed = _parser.parse(
          engineId: engineId,
          payload: raw,
          sourceId: 'personal-server',
        );
        return KingConnectionSourceSelection(
          mode: mode,
          engineId: engineId,
          profiles: List.unmodifiable(parsed),
          failures: parsed.isEmpty
              ? const [
                  KingServerSourceFailure(
                    sourceId: 'personal-server',
                    message: 'Configuration is not valid for the selected engine.',
                  ),
                ]
              : const [],
        );
      case KingConnectionSourceMode.personalFolderDiscovery:
        final profiles = <KingServerProfile>[];
        final failures = <KingServerSourceFailure>[];
        final seen = <String>{};
        var index = 0;
        if (personalFolderEntries.isEmpty) {
          return KingConnectionSourceSelection(
            mode: mode,
            engineId: engineId,
            failures: const [
              KingServerSourceFailure(
                sourceId: 'personal-folder',
                message: 'The personal server folder contains no entries.',
              ),
            ],
          );
        }
        for (final entry in personalFolderEntries) {
          final raw = entry.trim();
          final sourceId = 'personal-folder-$index';
          index++;
          if (raw.isEmpty) continue;
          final parsed = _parser.parse(
            engineId: engineId,
            payload: raw,
            sourceId: sourceId,
          );
          if (parsed.isEmpty) {
            failures.add(KingServerSourceFailure(
              sourceId: sourceId,
              message: 'Entry is not valid for the selected engine.',
            ));
            continue;
          }
          for (final profile in parsed) {
            // Exact raw-config deduplication preserves distinct credentials
            // and extensions; no endpoint is discarded by host-only matching.
            final key = '${profile.format.name}: ${profile.raw.trim()}';
            if (seen.add(key)) profiles.add(profile);
          }
        }
        return KingConnectionSourceSelection(
          mode: mode,
          engineId: engineId,
          profiles: List.unmodifiable(profiles),
          failures: List.unmodifiable(failures),
        );
    }
  }
}

/// Explicit bridge from the four source modes to the pre-existing engine IDs.
/// This is an engine selector only; actual runtime availability is owned by
/// the existing adapter registry and is not inferred here.
abstract final class KingConnectionEngineIds {
  static const ordered = <String>[
    KingEngineId.xray,
    KingEngineId.hysteria2,
    KingEngineId.singBox,
    KingEngineId.shadowsocks,
    KingEngineId.wireGuard,
    KingEngineId.amneziaWg,
    KingEngineId.nthLink,
  ];
}
