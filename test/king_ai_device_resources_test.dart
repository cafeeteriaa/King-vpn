import 'package:flutter_test/flutter_test.dart';
import '../lib/king_ai_device_resources.dart';

void main() {
  const mib = 1024 * 1024;
  const gib = 1024 * mib;
  KingAiDeviceSnapshot snapshot({
    int physical = 8 * gib, int available = 3 * gib,
    int totalStorage = 128 * gib, int freeStorage = 20 * gib,
    bool lowMemory = false, int? thermal = 0,
  }) => KingAiDeviceSnapshot(
    physicalMemoryBytes: physical, availableMemoryBytes: available,
    totalStorageBytes: totalStorage, freeStorageBytes: freeStorage,
    lowMemory: lowMemory, thermalStatus: thermal, processorCount: 8,
    supportedAbis: const <String>['arm64-v8a'],
  );

  group('KingAiDeviceResources', () {
    test('has no fixed maximum RAM or tier table', () {
      for (final ram in <int>[4, 8, 24, 64, 128, 256, 512]) {
        final device = snapshot(physical: ram * gib);
        expect(device.physicalMemoryBytes, ram * gib);
        expect(KingAiDeviceResources.canLoadModel(device, minimumAvailableMemoryBytes: 1 * gib), isTrue);
      }
    });
    test('storage reserve grows with volume capacity', () {
      expect(KingAiDeviceResources.storageReserveBytes(256 * gib), greaterThan(KingAiDeviceResources.storageReserveBytes(32 * gib)));
    });
    test('download requires model bytes after dynamic safety reserve', () {
      final device = snapshot(totalStorage: 128 * gib, freeStorage: 15 * gib);
      expect(KingAiDeviceResources.canDownloadModel(device, 2 * gib), isTrue);
      expect(KingAiDeviceResources.canDownloadModel(device, 5 * gib), isFalse);
    });
    test('low memory blocks download and inference', () {
      final device = snapshot(lowMemory: true);
      expect(KingAiDeviceResources.canDownloadModel(device, 1 * gib), isFalse);
      expect(KingAiDeviceResources.canLoadModel(device, minimumAvailableMemoryBytes: 1 * gib), isFalse);
    });
    test('insufficient available RAM blocks inference', () {
      expect(KingAiDeviceResources.canLoadModel(snapshot(available: 700 * mib), minimumAvailableMemoryBytes: 1 * gib), isFalse);
    });
    test('severe thermal pressure defers model loading', () {
      expect(KingAiDeviceResources.canLoadModel(snapshot(thermal: 4), minimumAvailableMemoryBytes: 1 * gib), isFalse);
    });
    test('unknown thermal status is not treated as a thermal failure', () {
      expect(KingAiDeviceResources.canLoadModel(snapshot(thermal: null), minimumAvailableMemoryBytes: 1 * gib), isTrue);
    });
    test('storage exhaustion never authorizes deleting user data', () {
      expect(KingAiDeviceResources.canDownloadModel(snapshot(freeStorage: 700 * mib), 1), isFalse);
    });
  });
}