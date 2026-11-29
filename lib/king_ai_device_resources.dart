import 'dart:io';

import 'package:flutter/services.dart';

/// Runtime facts reported by the host OS. RAM is never bucketed into fixed
/// device tiers; every decision uses the current measured values.
class KingAiDeviceSnapshot {
  const KingAiDeviceSnapshot({
    required this.physicalMemoryBytes,
    required this.availableMemoryBytes,
    required this.totalStorageBytes,
    required this.freeStorageBytes,
    required this.lowMemory,
    required this.thermalStatus,
    required this.processorCount,
    required this.supportedAbis,
  });

  final int physicalMemoryBytes;
  final int availableMemoryBytes;
  final int totalStorageBytes;
  final int freeStorageBytes;
  final bool lowMemory;
  final int? thermalStatus;
  final int processorCount;
  final List<String> supportedAbis;

  factory KingAiDeviceSnapshot.fromMap(Map<Object?, Object?> map) {
    int readInt(String key) {
      final value = map[key];
      if (value is int && value >= 0) return value;
      throw FormatException('Invalid device resource field: $key');
    }
    final physicalMemory = readInt('physicalMemoryBytes');
    final availableMemory = readInt('availableMemoryBytes');
    final totalStorage = readInt('totalStorageBytes');
    final freeStorage = readInt('freeStorageBytes');
    final processorCount = readInt('processorCount');
    if (physicalMemory == 0 || availableMemory > physicalMemory ||
        totalStorage == 0 || freeStorage > totalStorage || processorCount == 0) {
      throw const FormatException('Inconsistent device resource snapshot');
    }
    final rawAbis = map['supportedAbis'];
    return KingAiDeviceSnapshot(
      physicalMemoryBytes: physicalMemory,
      availableMemoryBytes: availableMemory,
      totalStorageBytes: totalStorage,
      freeStorageBytes: freeStorage,
      lowMemory: map['lowMemory'] == true,
      thermalStatus: map['thermalStatus'] is int ? map['thermalStatus'] as int : null,
      processorCount: processorCount,
      supportedAbis: rawAbis is List ? rawAbis.whereType<String>().toList(growable: false) : const <String>[],
    );
  }
}

/// Dynamic admission policy shared by KING AI tasks. No RAM tiers or maximum.
class KingAiDeviceResources {
  KingAiDeviceResources._();
  static const MethodChannel _channel = MethodChannel('king/ai_device');
  static const int _minimumStorageReserveBytes = 768 * 1024 * 1024;
  static const int severeThermalStatus = 4;

  static int storageReserveBytes(int totalStorageBytes) {
    if (totalStorageBytes <= 0) return _minimumStorageReserveBytes;
    final proportionalReserve = totalStorageBytes ~/ 64;
    return proportionalReserve > _minimumStorageReserveBytes ? proportionalReserve : _minimumStorageReserveBytes;
  }

  static int usableAiStorageBytes(KingAiDeviceSnapshot snapshot) {
    final usable = snapshot.freeStorageBytes - storageReserveBytes(snapshot.totalStorageBytes);
    return usable > 0 ? usable : 0;
  }

  static bool canDownloadModel(KingAiDeviceSnapshot snapshot, int modelSizeBytes) {
    if (modelSizeBytes <= 0 || snapshot.lowMemory) return false;
    return usableAiStorageBytes(snapshot) >= modelSizeBytes;
  }

  static bool canLoadModel(KingAiDeviceSnapshot snapshot, {required int minimumAvailableMemoryBytes}) {
    if (minimumAvailableMemoryBytes < 0 || snapshot.lowMemory) return false;
    if (snapshot.availableMemoryBytes < minimumAvailableMemoryBytes) return false;
    final thermal = snapshot.thermalStatus;
    return thermal == null || thermal < severeThermalStatus;
  }

  /// Android adapter is live in this stage. Other hosts implement this contract later.
  static Future<KingAiDeviceSnapshot?> read() async {
    if (!Platform.isAndroid) return null;
    try {
      final raw = await _channel.invokeMapMethod<Object?, Object?>('snapshot');
      if (raw == null) return null;
      return KingAiDeviceSnapshot.fromMap(raw);
    } on MissingPluginException {
      // A WorkManager headless engine may not host the Activity channel.
      // The local-inference plugin still performs its own model compatibility
      // check before a background engine is created.
      return null;
    }
  }

  static Future<void> ensureModelDownloadAllowed(int modelSizeBytes) async {
    final snapshot = await read();
    if (snapshot == null) throw StateError('وضعیت فضای ذخیره‌سازی دستگاه قابل بررسی نیست؛ دانلود مدل متوقف شد.');
    if (!canDownloadModel(snapshot, modelSizeBytes)) {
      throw StateError('فضای آزاد کافی برای مدل و فضای امن سیستم وجود ندارد. هیچ فایل شخصی پاک نمی‌شود.');
    }
  }

  static Future<void> ensureModelLoadAllowed({
    required int minimumAvailableMemoryBytes,
    bool allowUnavailableSnapshot = false,
  }) async {
    final snapshot = await read();
    // Only the WorkManager headless path may rely on the inference plugin's
    // own compatibility gate when the Activity-owned channel is unavailable.
    if (snapshot == null) {
      if (allowUnavailableSnapshot) return;
      throw StateError('وضعیت حافظه دستگاه قابل بررسی نیست؛ بارگذاری مدل متوقف شد.');
    }
    if (!canLoadModel(snapshot, minimumAvailableMemoryBytes: minimumAvailableMemoryBytes)) {
      throw StateError('حافظه آزاد یا وضعیت حرارتی دستگاه برای بارگذاری امن مدل مناسب نیست.');
    }
  }
}