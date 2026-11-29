import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:koni_archive/io.dart';

import '../lib/king_ai_file_vault.dart';

void main() {
  group('KING AI File Vault Office integration', () {
    late Directory temp;

    setUp(() async {
      temp = await Directory.systemTemp.createTemp('king-vault-office-');
    });

    tearDown(() async {
      if (await temp.exists()) await temp.delete(recursive: true);
    });

    test('ZIP signatures do not misclassify Office packages as archives', () {
      const zipSignature = <int>[0x50, 0x4b, 0x03, 0x04];

      expect(
        KingAiFileVault.classify(
          'report.docx',
          'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          signature: zipSignature,
        ),
        KingAiFileKind.document,
      );
      expect(
        KingAiFileVault.classify(
          'book.epub',
          'application/epub+zip',
          signature: zipSignature,
        ),
        KingAiFileKind.document,
      );
      expect(
        KingAiFileVault.classify(
          'backup.zip',
          'application/zip',
          signature: zipSignature,
        ),
        KingAiFileKind.archive,
      );
    });

    test('routes a managed DOCX through the isolate-backed reader', () async {
      final file = File('${temp.path}/managed.docx');
      await _writeZip(file.path, <String, String>{
        'word/document.xml':
            '<w:document xmlns:w="urn:w"><w:body><w:p><w:r><w:t>Vault Office integration</w:t></w:r></w:p></w:body></w:document>',
      });
      final original = await file.readAsBytes();
      final managed = KingAiManagedFile(
        name: 'managed.docx',
        path: file.path,
        sizeBytes: original.length,
        mimeType:
            'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
        sha256: 'fixture-only',
        kind: KingAiFileVault.classify(
          'managed.docx',
          'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
          signature: original.take(4).toList(),
        ),
      );

      final result =
          await KingAiFileVault.instance.readOfficeDocumentFile(managed);

      expect(result.format, 'DOCX');
      expect(result.text, contains('Vault Office integration'));
      expect(await file.readAsBytes(), original);
    });

    test('rejects non-document managed files before opening them', () async {
      final file = File('${temp.path}/not-a-document.bin');
      await file.writeAsBytes(<int>[1, 2, 3]);
      final managed = KingAiManagedFile(
        name: 'not-a-document.bin',
        path: file.path,
        sizeBytes: 3,
        mimeType: 'application/octet-stream',
        sha256: 'fixture-only',
        kind: KingAiFileKind.binary,
      );

      await expectLater(
        KingAiFileVault.instance.readOfficeDocumentFile(managed),
        throwsStateError,
      );
    });

    test('rejects document names without a registered Office reader', () async {
      final file = File('${temp.path}/legacy.doc');
      await file.writeAsBytes(<int>[1, 2, 3]);
      final managed = KingAiManagedFile(
        name: 'legacy.doc',
        path: file.path,
        sizeBytes: 3,
        mimeType: 'application/msword',
        sha256: 'fixture-only',
        kind: KingAiFileKind.document,
      );

      await expectLater(
        KingAiFileVault.instance.readOfficeDocumentFile(managed),
        throwsStateError,
      );
    });
  });
}

Future<void> _writeZip(
  String path,
  Map<String, String> files,
) async {
  final writer = await createArchiveFile(
    path,
    format: const ZipWriteFormat(),
  );
  try {
    for (final entry in files.entries) {
      await writer.addBytes(
        ArchiveEntrySpec(path: entry.key),
        utf8.encode(entry.value),
      );
    }
  } finally {
    await writer.close();
  }
}
