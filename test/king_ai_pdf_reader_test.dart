import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import '../lib/king_ai_pdf_reader.dart';
import '../lib/king_ai_file_vault.dart';

void main() {
  group('KING AI bounded PDF reader', () {
    test('extracts literal text, metadata and page count without rendering', () {
      final pdf = _pdf(<String>[
        '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
        '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
        '3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R >> endobj',
        '4 0 obj << /Length 42 >> stream\nBT (Hello KING) Tj ET\nendstream endobj',
        '5 0 obj << /Title (KING Report) /Author (Owner) >> endobj',
        '6 0 obj << /Producer (Test) >> endobj',
      ], info: '5 0 R');
      final result = KingAiPdfReader.readBytes(pdf);
      expect(result.version, '1.7');
      expect(result.pageCount, 1);
      expect(result.title, 'KING Report');
      expect(result.author, 'Owner');
      expect(result.text, contains('Hello KING'));
      expect(result.sourceBytes, pdf.length);
    });

    test('extracts Flate-compressed page content within the output budget', () {
      final compressed = ZLibEncoder(raw: true).convert(
        latin1.encode('BT (Compressed PDF text) Tj ET'),
      );
      final stream = latin1.decode(compressed);
      final pdf = _pdf(<String>[
        '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
        '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
        '3 0 obj << /Type /Page /Contents 4 0 R >> endobj',
        '4 0 obj << /Filter /FlateDecode /Length ${compressed.length} >> stream\\n${stream}\\nendstream endobj',
      ]);
      final result = KingAiPdfReader.readBytes(pdf);
      expect(result.text, contains('Compressed PDF text'));
      expect(result.decodedStreamBytes, greaterThan(0));
      expect(
        () => KingAiPdfReader.readBytes(pdf, maxDecodedStreamBytes: 4),
        throwsStateError,
      );
    });

    test('extracts escaped and UTF-16BE PDF strings', () {
      final pdf = _pdf(<String>[
        '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
        '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
        '3 0 obj << /Type /Page /Parent 2 0 R /Contents 4 0 R >> endobj',
        r'4 0 obj << >> stream' '\nBT (Line\\nTwo) Tj <FEFF004B0049004E0047> Tj ET\nendstream endobj',
      ]);
      final result = KingAiPdfReader.readBytes(pdf);
      expect(result.text, contains('Line\nTwo'));
      expect(result.text, contains('KING'));
    });

    test('rejects invalid headers, missing EOF and encrypted PDFs', () {
      expect(
        () => KingAiPdfReader.readBytes(utf8.encode('not a PDF')),
        throwsFormatException,
      );
      expect(
        () => KingAiPdfReader.readBytes(utf8.encode('%PDF-1.7\n1 0 obj')),
        throwsFormatException,
      );
      expect(
        () => KingAiPdfReader.readBytes(
          utf8.encode('%PDF-1.7\n/Encrypt 4 0 R\n%%EOF'),
        ),
        throwsFormatException,
      );
    });

    test('enforces input, decoded-stream, object and character budgets', () {
      final pdf = _pdf(<String>[
        '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
        '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
        '3 0 obj << /Type /Page /Contents 4 0 R >> endobj',
        '4 0 obj << >> stream\nBT (A fairly long preview text) Tj ET\nendstream endobj',
      ]);
      expect(
        () => KingAiPdfReader.readBytes(pdf, maxCharacters: 3),
        throwsStateError,
      );
      expect(
        () => KingAiPdfReader.readBytes(pdf, maxObjects: 2),
        throwsStateError,
      );
      expect(
        () => KingAiPdfReader.readBytes(pdf, maxDecodedStreamBytes: 4),
        throwsStateError,
      );
    });

    test('handles PDF arrays and ignores non-text operators', () {
      final pdf = _pdf(<String>[
        '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
        '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
        '3 0 obj << /Type /Page /Contents [4 0 R 5 0 R] >> endobj',
        '4 0 obj << >> stream\nBT 10 10 Td (First) Tj ET\nendstream endobj',
        '5 0 obj << >> stream\nBT [(Second) -20 (Page)] TJ ET\nendstream endobj',
      ]);
      final result = KingAiPdfReader.readBytes(pdf);
      expect(result.text, contains('First'));
      expect(result.text, contains('Second'));
      expect(result.text, contains('Page'));
    });

    test('reports active content and unsupported font maps without executing', () {
      final pdf = _pdf(<String>[
        '1 0 obj << /Type /Catalog /Pages 2 0 R /OpenAction 7 0 R >> endobj',
        '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
        '3 0 obj << /Type /Page /Contents 4 0 R /Resources << /Font << /F1 6 0 R >> >> >> endobj',
        '4 0 obj << >> stream\nBT (Safe) Tj ET\nendstream endobj',
        '6 0 obj << /Type /Font /ToUnicode 8 0 R >> endobj',
        '7 0 obj << /S /JavaScript /JS (app.alert) >> endobj',
      ]);
      final result = KingAiPdfReader.readBytes(pdf);
      expect(result.text, contains('Safe'));
      expect(result.warnings.join(' '), contains('JavaScript'));
      expect(result.warnings.join(' '), contains('ToUnicode'));
    });

    test('routes a managed PDF through the file vault adapter', () async {
      final dir = await Directory.systemTemp.createTemp('king-vault-pdf-');
      try {
        final file = File('${dir.path}/managed.pdf');
        final bytes = _pdf(<String>[
          '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
          '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
          '3 0 obj << /Type /Page /Contents 4 0 R >> endobj',
          '4 0 obj << >> stream\\nBT (Vault integration) Tj ET\\nendstream endobj',
        ]);
        await file.writeAsBytes(bytes);
        final managed = KingAiManagedFile(
          name: 'managed.pdf',
          path: file.path,
          sizeBytes: bytes.length,
          mimeType: 'application/pdf',
          sha256: 'test-fixture',
          kind: KingAiFileKind.document,
        );
        final result = await KingAiFileVault.instance.readPdfFile(managed);
        expect(result.text, contains('Vault integration'));
        expect(await file.readAsBytes(), bytes);
        final wrongKind = KingAiManagedFile(
          name: 'managed.pdf',
          path: file.path,
          sizeBytes: bytes.length,
          mimeType: 'application/pdf',
          sha256: 'test-fixture',
          kind: KingAiFileKind.binary,
        );
        await expectLater(
          KingAiFileVault.instance.readPdfFile(wrongKind),
          throwsStateError,
        );
      } finally {
        await dir.delete(recursive: true);
      }
    });

    test('reads a file through bounded file API', () async {
      final dir = await Directory.systemTemp.createTemp('king-pdf-reader-');
      try {
        final file = File('${dir.path}/sample.pdf');
        await file.writeAsBytes(_pdf(<String>[
          '1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj',
          '2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj',
          '3 0 obj << /Type /Page /Contents 4 0 R >> endobj',
          '4 0 obj << >> stream\nBT (From file) Tj ET\nendstream endobj',
        ]));
        final result = await KingAiPdfReader.readFile(file);
        expect(result.text, contains('From file'));
        await expectLater(
          KingAiPdfReader.readFile(file, maxBytes: 8),
          throwsStateError,
        );
      } finally {
        await dir.delete(recursive: true);
      }
    });
  });
}

List<int> _pdf(List<String> objects, {String? info}) {
  final source = StringBuffer('%PDF-1.7\n');
  for (final object in objects) {
    source.writeln(object);
  }
  if (info != null) {
    source.writeln('trailer << /Root 1 0 R /Info $info >>');
  } else {
    source.writeln('trailer << /Root 1 0 R >>');
  }
  source.writeln('%%EOF');
  return latin1.encode(source.toString());
}
