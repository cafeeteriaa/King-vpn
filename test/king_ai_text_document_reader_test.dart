import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import '../lib/king_ai_text_document_reader.dart';

void main() {
  group('KING AI bounded text document reader', () {
    late Directory temp;

    setUp(() async {
      temp = await Directory.systemTemp.createTemp('king-ai-text-reader-');
    });

    tearDown(() async {
      if (await temp.exists()) await temp.delete(recursive: true);
    });

    test('recognizes structured text, source, subtitle and dotfile names', () {
      expect(KingAiTextDocumentReader.supportsName('report.json'), isTrue);
      expect(KingAiTextDocumentReader.supportsName('table.csv'), isTrue);
      expect(KingAiTextDocumentReader.supportsName('page.html'), isTrue);
      expect(KingAiTextDocumentReader.supportsName('captions.srt'), isTrue);
      expect(KingAiTextDocumentReader.supportsName('.gitignore'), isTrue);
      expect(KingAiTextDocumentReader.supportsName('.env'), isTrue);
      expect(KingAiTextDocumentReader.supportsName('Dockerfile'), isTrue);
      expect(KingAiTextDocumentReader.supportsName('scan.pdf'), isFalse);
      expect(KingAiTextDocumentReader.supportsName('movie.mp4'), isFalse);
    });

    test('reads UTF-8 and strips a UTF-8 BOM', () async {
      final file = File('${temp.path}/notes.txt');
      await file.writeAsBytes([0xef, 0xbb, 0xbf, ...utf8.encode('سلام KING')]);
      expect(
        await KingAiTextDocumentReader.readFile(file),
        'سلام KING',
      );
    });

    test('decodes UTF-16 little-endian text with BOM', () async {
      final file = File('${temp.path}/utf16.txt');
      await file.writeAsBytes([
        0xff, 0xfe,
        0x4b, 0x00,
        0x49, 0x00,
        0x4e, 0x00,
        0x47, 0x00,
      ]);
      expect(await KingAiTextDocumentReader.readFile(file), 'KING');
    });

    test('pretty prints valid JSON without executing embedded content', () async {
      final file = File('${temp.path}/data.json');
      await file.writeAsString('{"name":"KING","enabled":true}');
      final preview = await KingAiTextDocumentReader.readFile(file);
      expect(preview, contains('"name": "KING"'));
      expect(preview, contains('"enabled": true'));
    });

    test('rejects invalid JSON with a format error', () async {
      final file = File('${temp.path}/invalid.json');
      await file.writeAsString('{"broken":');
      await expectLater(
        KingAiTextDocumentReader.readFile(file),
        throwsFormatException,
      );
    });

    test('rejects binary payloads instead of displaying them as text', () async {
      final file = File('${temp.path}/binary.txt');
      await file.writeAsBytes([0x41, 0x00, 0x42, 0x00]);
      await expectLater(
        KingAiTextDocumentReader.readFile(file),
        throwsFormatException,
      );
    });

    test('enforces byte and character budgets before preview', () async {
      final file = File('${temp.path}/large.txt');
      await file.writeAsString('123456789');
      await expectLater(
        KingAiTextDocumentReader.readFile(file, maxBytes: 4),
        throwsStateError,
      );
      await expectLater(
        KingAiTextDocumentReader.readFile(file, maxCharacters: 4),
        throwsStateError,
      );
    });

    test('rejects invalid resource limits', () async {
      final file = File('${temp.path}/ok.txt');
      await file.writeAsString('ok');
      await expectLater(
        KingAiTextDocumentReader.readFile(file, maxBytes: 0),
        throwsArgumentError,
      );
    });
  });
}
