import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:koni_archive/io.dart';

import '../lib/king_ai_file_vault.dart';

Future<File> _writeZip(
  Directory root,
  String name,
  List<MapEntry<String, List<int>>> files, {
  bool allowUnsafePaths = false,
  String? password,
}) async {
  final sink = BytesBuilderSink();
  final writer = Archive.create(
    sink,
    format: const ZipWriteFormat(),
    options: ArchiveWriteOptions(
      allowUnsafePaths: allowUnsafePaths,
      password: password,
    ),
  );
  for (final file in files) {
    await writer.addBytes(
      ArchiveEntrySpec(path: file.key),
      Uint8List.fromList(file.value),
    );
  }
  await writer.close();
  await sink.close();
  final output = File('${root.path}/$name');
  await output.writeAsBytes(sink.takeBytes(), flush: true);
  return output;
}

Future<File> _write7z(Directory root, String name, {String? password}) async {
  final sink = BytesBuilderSink();
  final writer = Archive.create(
    sink,
    format: const SevenZWriteFormat(),
    options: ArchiveWriteOptions(password: password),
  );
  await writer.addBytes(
    ArchiveEntrySpec(path: 'folder/inside.txt'),
    Uint8List.fromList('7Z streaming'.codeUnits),
  );
  await writer.close();
  await sink.close();
  final output = File('${root.path}/$name');
  await output.writeAsBytes(sink.takeBytes(), flush: true);
  return output;
}

void main() {
  group('KING AI bounded archive engine', () {
    late Directory temp;

    setUp(() async {
      temp = await Directory.systemTemp.createTemp('king-ai-archive-');
    });

    tearDown(() async {
      if (await temp.exists()) await temp.delete(recursive: true);
    });

    test('inspects and transactionally extracts a ZIP without altering source', () async {
      final source = await _writeZip(
        temp,
        'sample.zip',
        [MapEntry('folder/hello.txt', 'KING AI'.codeUnits)],
      );

      final report = await KingAiFileVault.inspectArchivePath(source.path);
      expect(report.kind, 'ZIP');
      expect(report.entries, 1);
      expect(report.localExtractionSupported, isTrue);

      final extracted = await KingAiFileVault.extractArchivePath(
        source.path,
        temp,
        outputName: 'unpacked',
      );
      expect(
        await File('${extracted.path}/folder/hello.txt').readAsString(),
        'KING AI',
      );
      expect(await source.exists(), isTrue);
    });

    test('inspects and extracts a 7z archive through the same engine', () async {
      final source = await _write7z(temp, 'sample.7z');
      final report = await KingAiFileVault.inspectArchivePath(source.path);
      expect(report.kind, '7Z');
      expect(report.localExtractionSupported, isTrue);
      final extracted = await KingAiFileVault.extractArchivePath(
        source.path,
        temp,
        outputName: 'unpacked-7z',
      );
      expect(
        await File('${extracted.path}/folder/inside.txt').readAsString(),
        '7Z streaming',
      );
      expect(await source.exists(), isTrue);
    });

    test('prompts for and extracts password-protected ZIP archives', () async {
      final source = await _writeZip(
        temp,
        'encrypted.zip',
        [MapEntry('secret.txt', 'private'.codeUnits)],
        password: 'king-secret',
      );

      final locked = await KingAiFileVault.inspectArchivePath(source.path);
      expect(locked.passwordRequired, isTrue);
      expect(locked.localExtractionSupported, isFalse);

      const limits = KingAiArchiveLimits(password: 'king-secret');
      final unlocked = await KingAiFileVault.inspectArchivePath(
        source.path,
        limits: limits,
      );
      expect(unlocked.passwordRequired, isFalse);
      expect(unlocked.localExtractionSupported, isTrue);

      final extracted = await KingAiFileVault.extractArchivePath(
        source.path,
        temp,
        outputName: 'encrypted-out',
        limits: limits,
      );
      expect(
        await File('${extracted.path}/secret.txt').readAsString(),
        'private',
      );
      expect(await source.exists(), isTrue);
    });

    test('prompts for and extracts password-protected 7z archives', () async {
      final source = await _write7z(
        temp,
        'encrypted.7z',
        password: 'king-secret',
      );

      final locked = await KingAiFileVault.inspectArchivePath(source.path);
      expect(locked.passwordRequired, isTrue);
      expect(locked.localExtractionSupported, isFalse);

      const limits = KingAiArchiveLimits(password: 'king-secret');
      final unlocked = await KingAiFileVault.inspectArchivePath(
        source.path,
        limits: limits,
      );
      expect(unlocked.passwordRequired, isFalse);
      expect(unlocked.localExtractionSupported, isTrue);

      final extracted = await KingAiFileVault.extractArchivePath(
        source.path,
        temp,
        outputName: 'encrypted-7z-out',
        limits: limits,
      );
      expect(
        await File('${extracted.path}/folder/inside.txt').readAsString(),
        '7Z streaming',
      );
      expect(await source.exists(), isTrue);
    });

    test('rejects a per-entry expansion over the configured limit', () async {
      final source = await _writeZip(
        temp,
        'large.zip',
        [MapEntry('large.bin', List<int>.filled(128, 7))],
      );

      await expectLater(
        KingAiFileVault.extractArchivePath(
          source.path,
          temp,
          outputName: 'limited',
          limits: const KingAiArchiveLimits(
            maxEntryBytes: 64,
            maxContainerDecodeBytes: 1024,
            maxTotalExtractedBytes: 1024,
          ),
        ),
        throwsStateError,
      );
      expect(await Directory('${temp.path}/limited.staging').exists(), isFalse);
      expect(await source.exists(), isTrue);
    });

    test('enforces total extracted bytes and rolls back staging output', () async {
      final source = await _writeZip(
        temp,
        'total.zip',
        [
          MapEntry('one.bin', [1, 2, 3, 4]),
          MapEntry('two.bin', [5, 6, 7, 8]),
        ],
      );

      await expectLater(
        KingAiFileVault.extractArchivePath(
          source.path,
          temp,
          outputName: 'total-out',
          limits: const KingAiArchiveLimits(
            maxEntryBytes: 16,
            maxContainerDecodeBytes: 1024,
            maxTotalExtractedBytes: 6,
          ),
        ),
        throwsStateError,
      );
      expect(await Directory('${temp.path}/total-out').exists(), isFalse);
      expect(await Directory('${temp.path}/total-out.staging').exists(), isFalse);
    });

    test('rejects Zip Slip entries and leaves no partial extraction', () async {
      final source = await _writeZip(
        temp,
        'hostile.zip',
        [MapEntry('../escape.txt', 'no'.codeUnits)],
        allowUnsafePaths: true,
      );

      await expectLater(
        KingAiFileVault.extractArchivePath(
          source.path,
          temp,
          outputName: 'hostile-out',
        ),
        throwsFormatException,
      );
      expect(await File('${temp.path}/escape.txt').exists(), isFalse);
      expect(await Directory('${temp.path}/hostile-out.staging').exists(), isFalse);
      expect(await source.exists(), isTrue);
    });

    test('sanitizes control characters in extraction output names', () async {
      final source = await _writeZip(
        temp,
        'control-name.zip',
        [MapEntry('safe.txt', 'ok'.codeUnits)],
      );
      final extracted = await KingAiFileVault.extractArchivePath(
        source.path,
        temp,
        outputName: 'bad\nname',
      );
      expect(extracted.path.endsWith('bad_name'), isTrue);
      expect(await source.exists(), isTrue);
    });

    test('rejects duplicate paths after separator and dot normalization', () async {
      final source = await _writeZip(
        temp,
        'normalized-duplicate.zip',
        [
          MapEntry('folder//same.txt', 'first'.codeUnits),
          MapEntry('folder/./same.txt', 'second'.codeUnits),
        ],
      );

      await expectLater(
        KingAiFileVault.extractArchivePath(
          source.path,
          temp,
          outputName: 'normalized-duplicate-out',
        ),
        throwsFormatException,
      );
      expect(
        await Directory('\${temp.path}/normalized-duplicate-out').exists(),
        isFalse,
      );
      expect(
        await Directory('\${temp.path}/normalized-duplicate-out.staging').exists(),
        isFalse,
      );
      expect(await source.exists(), isTrue);
    });

    test('archive limits reject invalid configuration', () {
      expect(
        () => const KingAiArchiveLimits(maxEntryCount: 0).validate(),
        throwsArgumentError,
      );
    });
  });
}
