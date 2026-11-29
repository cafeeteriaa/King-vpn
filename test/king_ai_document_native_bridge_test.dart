import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import '../lib/king_ai_document_native_bridge.dart';
import '../lib/king_ai_office_document_reader.dart';

void main() {
  group('KING AI Rust document bridge', () {
    test('keeps the native bridge dormant on non-Android hosts', () async {
      if (Platform.isAndroid) return;
      final directory =
          await Directory.systemTemp.createTemp('king-ai-native-bridge-');
      try {
        final file = File('\${directory.path}/sample.docx');
        await file.writeAsBytes(<int>[0x50, 0x4b, 0x03, 0x04]);
        final result = await KingAiDocumentNativeBridge.readFile(
          file,
          maxInputBytes: 1024,
          maxEntries: 10,
          maxEntryBytes: 512,
          maxTotalDecodedBytes: 1024,
          maxCharacters: 1024,
        );
        expect(result, isNull);
      } finally {
        await directory.delete(recursive: true);
      }
    });

    test('validates and maps the stable native result schema', () {
      final result = KingAiOfficeDocument.fromNativeMap(<String, dynamic>{
        'format': 'DOCX',
        'sourceBytes': 128,
        'archiveEntries': 3,
        'decodedBytes': 64,
        'characterCount': 11,
        'sections': <Object>[
          <String, Object>{
            'path': 'word/document.xml',
            'text': 'Hello King',
          },
        ],
        'warnings': <String>['Active content was not executed.'],
      });

      expect(result.format, 'DOCX');
      expect(result.sourceBytes, 128);
      expect(result.archiveEntries, 3);
      expect(result.decodedBytes, 64);
      expect(result.characterCount, 11);
      expect(result.text, 'Hello King');
      expect(result.warnings, contains('Active content was not executed.'));
    });

    test('rejects malformed native result schemas', () {
      expect(
        () => KingAiOfficeDocument.fromNativeMap(<String, dynamic>{
          'format': 'DOCX',
          'sourceBytes': 'not-a-number',
        }),
        throwsFormatException,
      );
    });
  });
}
