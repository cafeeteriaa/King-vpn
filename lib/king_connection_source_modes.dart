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
  const KingConnectionSourceSelector({
    KingServerPayloadParser? parser,
  }) : _parser = parser ?? KingServerPayloadParser();

  final KingServerPayloadParser _parser;

  static const modes = KingConnectionSourceMode.values;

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
        );
      case KingConnectionSourceMode.offline:
        return KingConnectionSourceSelection(
          mode: mode,
          engineId: engineId,
          offlineImportKinds: List.unmodifiable(
            KingEngineServerSourceCatalog.offline,
          ),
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
