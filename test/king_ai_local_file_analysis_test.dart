import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:koni_archive/io.dart';

import '../lib/king_ai_file_vault.dart';
import '../lib/king_ai_local_file_analysis.dart';

void main() {
  group('KING AI local file analysis', () {
    late Directory temporaryDirectory;

    setUp(() async {
      temporaryDirectory =
          await Directory.systemTemp.createTemp('king-ai-local-file-test-');
    });

    tearDown(() async {
      if (await temporaryDirectory.exists()) {
        await temporaryDirectory.delete(recursive: true);
      }
    });

    test('supports only formats with a real local text/document reader', () {
      KingAiManagedFile managed(String name, KingAiFileKind kind) =>
          KingAiManagedFile(
            name: name,
            path: '/not-opened/' + name,
            sizeBytes: 1,
            mimeType: 'application/octet-stream',
            sha256: 'unavailable',
            kind: kind,
          );

      expect(
        KingAiLocalFileAnalysis.supports(
          managed('notes.md', KingAiFileKind.text),
        ),
        isTrue,
      );
      expect(
        KingAiLocalFileAnalysis.supports(
          managed('source.dart', KingAiFileKind.code),
        ),
        isTrue,
      );
      expect(
        KingAiLocalFileAnalysis.supports(
          managed('report.pdf', KingAiFileKind.document),
        ),
        isTrue,
      );
      expect(
        KingAiLocalFileAnalysis.supports(
          managed('legacy.doc', KingAiFileKind.document),
        ),
        isFalse,
      );
      expect(
        KingAiLocalFileAnalysis.supports(
          managed('bundle.zip', KingAiFileKind.archive),
        ),
        isTrue,
      );
      expect(
        KingAiLocalFileAnalysis.supports(
          managed('photo.png', KingAiFileKind.image),
        ),
        isFalse,
      );
      expect(
        KingAiLocalFileAnalysis.supports(
          managed('voice.opus', KingAiFileKind.audio),
        ),
        isFalse,
      );
      expect(
        KingAiLocalFileAnalysis.supports(
          managed('movie.mp4', KingAiFileKind.video),
        ),
        isFalse,
      );
      expect(
        KingAiLocalFileAnalysis.supports(
          managed('unknown.bin', KingAiFileKind.binary),
        ),
        isFalse,
      );
    });

    test('analyzes local text, redacts secrets and preserves original bytes',
        () async {
      final file = File(temporaryDirectory.path + '/notes.txt');
      const secret = 'ghp_123456789012345678901234567890';
      final original = utf8.encode('سلام کینگ. این متن برای تحلیل است. ' + secret);
      await file.writeAsBytes(original);
      final managed = KingAiManagedFile(
        name: 'notes.txt',
        path: file.path,
        sizeBytes: original.length,
        mimeType: 'text/plain',
        sha256: sha256.convert(original).toString(),
        kind: KingAiFileKind.text,
      );

      var capturedPrompt = '';
      final service = KingAiLocalFileAnalysis(
        infer: (prompt) async {
          capturedPrompt = prompt;
          return 'خلاصهٔ آزمایشی';
        },
      );
      final result = await service.analyze(
        managed,
        task: 'این فایل را خلاصه کن.',
      );

      expect(result.analysis, 'خلاصهٔ آزمایشی');
      expect(capturedPrompt, contains('سلام کینگ'));
      expect(capturedPrompt, isNot(contains(secret)));
      expect(capturedPrompt, contains('BEGIN UNTRUSTED LOCAL FILE DATA'));
      expect(result.warnings, isNotEmpty);
      expect(await file.readAsBytes(), original);
      expect(result.toMarkdown(), contains('پردازش با مدل محلی KING AI'));
    });

    test('extracts readable files from ZIP locally and skips binary entries',
        () async {
      final archiveFile = File(temporaryDirectory.path + '/bundle.zip');
      final archiveEntries = <String, List<int>>{
        'README.md': utf8.encode('Archive readme local analysis marker'),
        'lib/example.dart':
            utf8.encode('void main() { print("local-only"); }'),
      };
      // Binary entries sort before the source files. The analysis must classify
      // all entries first instead of exhausting its file budget on media.
      for (var index = 0; index < 70; index++) {
        final suffix = index.toString().padLeft(3, '0');
        archiveEntries['00-assets/picture-' + suffix + '.png'] =
            <int>[0x89, 0x50, 0x4e, 0x47, 0x00, index];
      }
      await _writeZip(archiveFile.path, archiveEntries);
      final original = await archiveFile.readAsBytes();
      final managed = KingAiManagedFile(
        name: 'bundle.zip',
        path: archiveFile.path,
        sizeBytes: original.length,
        mimeType: 'application/zip',
        sha256: sha256.convert(original).toString(),
        kind: KingAiFileVault.classify(
          'bundle.zip',
          'application/zip',
          signature: original.take(4).toList(),
        ),
      );

      var capturedPrompt = '';
      final service = KingAiLocalFileAnalysis(
        infer: (prompt) async {
          capturedPrompt = prompt;
          return 'تحلیل آرشیو';
        },
      );
      final result = await service.analyze(
        managed,
        task: 'ساختار آرشیو را توضیح بده.',
      );

      expect(result.analysis, 'تحلیل آرشیو');
      expect(capturedPrompt, contains('Archive readme local analysis marker'));
      expect(capturedPrompt, contains('void main()'));
      expect(result.sourceNames, contains('README.md'));
      expect(result.sourceNames, contains('lib/example.dart'));
      expect(result.skippedFiles, greaterThanOrEqualTo(1));
      expect(await archiveFile.readAsBytes(), original);
    });

    test('rejects unsupported media instead of pretending it was analyzed',
        () async {
      final file = File(temporaryDirectory.path + '/photo.png');
      final bytes = <int>[0x89, 0x50, 0x4e, 0x47, 0x00];
      await file.writeAsBytes(bytes);
      final managed = KingAiManagedFile(
        name: 'photo.png',
        path: file.path,
        sizeBytes: bytes.length,
        mimeType: 'image/png',
        sha256: sha256.convert(bytes).toString(),
        kind: KingAiFileKind.image,
      );
      final service = KingAiLocalFileAnalysis(
        infer: (_) async => 'must not be called',
      );

      await expectLater(
        service.analyze(managed, task: 'این تصویر را تحلیل کن.'),
        throwsUnsupportedError,
      );
    });

    test('rejects a managed file whose bytes changed after import', () async {
      final file = File(temporaryDirectory.path + '/changed.txt');
      final original = utf8.encode('original');
      await file.writeAsBytes(original);
      final managed = KingAiManagedFile(
        name: 'changed.txt',
        path: file.path,
        sizeBytes: original.length,
        mimeType: 'text/plain',
        sha256: sha256.convert(original).toString(),
        kind: KingAiFileKind.text,
      );
      await file.writeAsString('changed after import');

      final service = KingAiLocalFileAnalysis(
        infer: (_) async => 'must not be called',
      );
      await expectLater(
        service.analyze(managed, task: 'خلاصه کن.'),
        throwsStateError,
      );
    });
  });
}

Future<void> _writeZip(
  String path,
  Map<String, List<int>> files,
) async {
  final writer = await createArchiveFile(
    path,
    format: const ZipWriteFormat(),
  );
  try {
    for (final entry in files.entries) {
      await writer.addBytes(
        ArchiveEntrySpec(path: entry.key),
        entry.value,
      );
    }
  } finally {
    await writer.close();
  }
}
