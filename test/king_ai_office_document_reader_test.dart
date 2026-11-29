import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:koni_archive/io.dart';

import '../lib/king_ai_office_document_reader.dart';

void main() {
  group('KING AI bounded Office/OpenDocument/EPUB reader', () {
    late Directory temp;

    setUp(() async {
      temp = await Directory.systemTemp.createTemp('king-ai-office-reader-');
    });

    tearDown(() async {
      if (await temp.exists()) await temp.delete(recursive: true);
    });

    test('recognizes supported package-based document extensions', () {
      for (final name in <String>[
        'report.docx', 'macro.xlsm', 'slides.pptx', 'book.odt',
        'sheet.ods', 'presentation.odp', 'book.epub',
      ]) {
        expect(KingAiOfficeDocumentReader.supportsName(name), isTrue,
            reason: name);
      }
      expect(KingAiOfficeDocumentReader.supportsName('report.doc'), isFalse);
      expect(KingAiOfficeDocumentReader.supportsName('scan.pdf'), isFalse);
      expect(KingAiOfficeDocumentReader.supportsName('movie.mp4'), isFalse);
    });

    test('extracts DOCX paragraphs and preserves the original bytes', () async {
      final file = File('${temp.path}/report.docx');
      await _writeZip(file.path, <String, String>{
        'word/document.xml':
            '<w:document xmlns:w="urn:w"><w:body><w:p><w:r><w:t>Hello &amp; KING</w:t></w:r></w:p><w:p><w:r><w:t>Second paragraph</w:t></w:r></w:p></w:body></w:document>',
      });
      final bytes = await file.readAsBytes();
      final before = await file.readAsBytes();

      final result = await KingAiOfficeDocumentReader.readFile(file);

      expect(result.format, 'DOCX');
      expect(result.text, contains('Hello & KING'));
      expect(result.text, contains('Second paragraph'));
      expect(await file.readAsBytes(), before);
      expect(result.sourceBytes, bytes.length);
    });

    test('extracts XLSX shared strings and worksheet cell values', () async {
      final file = File('${temp.path}/sheet.xlsx');
      await _writeZip(file.path, <String, String>{
        'xl/workbook.xml':
            '<workbook><sheets><sheet name="Data" sheetId="1"/></sheets></workbook>',
        'xl/sharedStrings.xml':
            '<sst><si><t>Customer</t></si><si><t>Amount</t></si></sst>',
        'xl/worksheets/sheet1.xml':
            '<worksheet><sheetData><row><c t="s"><v>0</v></c><c><v>42</v></c></row></sheetData></worksheet>',
      });

      final result = await KingAiOfficeDocumentReader.readFile(file);

      expect(result.format, 'XLSX');
      expect(result.text, contains('Customer'));
      expect(result.text, contains('Amount'));
      expect(result.text, contains('42'));
      final worksheet = result.sections.firstWhere(
        (section) => section.path.startsWith('xl/worksheets/'),
      );
      expect(worksheet.text, contains('Customer'));
      expect(worksheet.text, contains('42'));
      expect(worksheet.text, isNot(contains('0')));
      expect(result.warnings.join(' '), contains('not calculated'));
    });

    test('extracts PPTX slide text without executing slide content', () async {
      final file = File('${temp.path}/slides.pptx');
      await _writeZip(file.path, <String, String>{
        'ppt/presentation.xml':
            '<p:presentation xmlns:p="urn:p"><p:sldIdLst/></p:presentation>',
        'ppt/slides/slide1.xml':
            '<p:sld xmlns:p="urn:p" xmlns:a="urn:a"><a:p><a:r><a:t>Slide one</a:t></a:r></a:p></p:sld>',
        'ppt/slides/slide2.xml':
            '<p:sld xmlns:p="urn:p" xmlns:a="urn:a"><a:p><a:r><a:t>Slide two</a:t></a:r></a:p></p:sld>',
      });

      final result = await KingAiOfficeDocumentReader.readFile(file);

      expect(result.format, 'PPTX');
      expect(result.text, contains('Slide one'));
      expect(result.text, contains('Slide two'));
      expect(result.warnings.join(' '), contains('not rendered'));
    });

    test('extracts OpenDocument content.xml', () async {
      final file = File('${temp.path}/notes.odt');
      await _writeZip(file.path, <String, String>{
        'mimetype': 'application/vnd.oasis.opendocument.text',
        'content.xml':
            '<office:document-content xmlns:office="urn:o" xmlns:text="urn:t"><office:body><office:text><text:p>OpenDocument text</text:p></office:text></office:body></office:document-content>',
        'meta.xml': '<office:document-meta><meta:title>Notes</meta:title></office:document-meta>',
      });

      final result = await KingAiOfficeDocumentReader.readFile(file);

      expect(result.format, 'ODT');
      expect(result.text, contains('OpenDocument text'));
      expect(result.text, contains('Notes'));
    });

    test('extracts ODS spreadsheet and ODP presentation text', () async {
      final sheet = File('${temp.path}/data.ods');
      await _writeZip(sheet.path, <String, String>{
        'mimetype': 'application/vnd.oasis.opendocument.spreadsheet',
        'content.xml':
            '<office:document-content><office:body><office:spreadsheet><table:table><table:table-row><table:table-cell><text:p>ODS cell</text:p></table:table-cell></table:table-row></table:table></office:spreadsheet></office:body></office:document-content>',
      });
      final sheetResult = await KingAiOfficeDocumentReader.readFile(sheet);
      expect(sheetResult.format, 'ODS');
      expect(sheetResult.text, contains('ODS cell'));

      final presentation = File('${temp.path}/deck.odp');
      await _writeZip(presentation.path, <String, String>{
        'mimetype': 'application/vnd.oasis.opendocument.presentation',
        'content.xml':
            '<office:document-content><office:body><office:presentation><draw:page><text:p>ODP slide</text:p></draw:page></office:presentation></office:body></office:document-content>',
      });
      final presentationResult =
          await KingAiOfficeDocumentReader.readFile(presentation);
      expect(presentationResult.format, 'ODP');
      expect(presentationResult.text, contains('ODP slide'));
    });

    test('extracts EPUB XHTML and ignores navigation documents', () async {
      final file = File('${temp.path}/book.epub');
      await _writeZip(file.path, <String, String>{
        'META-INF/container.xml':
            '<container><rootfiles><rootfile full-path="OEBPS/content.opf"/></rootfiles></container>',
        'OEBPS/content.opf':
            '<package><manifest><item id="nav" href="nav.xhtml" media-type="application/xhtml+xml" properties="nav"/><item id="one" href="chapter1.xhtml" media-type="application/xhtml+xml"/><item id="two" href="chapter2.xhtml" media-type="application/xhtml+xml"/></manifest><spine><itemref idref="two"/><itemref idref="one"/></spine></package>',
        'OEBPS/chapter1.xhtml':
            '<html xmlns="urn:x"><body><h1>Chapter one</h1><p>EPUB text one</p></body></html>',
        'OEBPS/chapter2.xhtml':
            '<html xmlns="urn:x"><body><h1>Chapter two</h1><p>EPUB text two</p></body></html>',
        'OEBPS/nav.xhtml':
            '<html><body><p>Navigation only</p></body></html>',
      });

      final result = await KingAiOfficeDocumentReader.readFile(file);

      expect(result.format, 'EPUB');
      expect(result.text, contains('Chapter one'));
      expect(result.text, contains('EPUB text one'));
      expect(result.text, contains('EPUB text two'));
      expect(result.sections.map((section) => section.path).toList(), <String>[
        'OEBPS/chapter2.xhtml',
        'OEBPS/chapter1.xhtml',
      ]);
      expect(result.text, isNot(contains('Navigation only')));
    });

    test('rejects DTD and custom entity declarations', () async {
      final file = File('${temp.path}/unsafe.docx');
      await _writeZip(file.path, <String, String>{
        'word/document.xml':
            '<!DOCTYPE document [<!ENTITY x SYSTEM "file:///etc/passwd">]><document>&x;</document>',
      });

      await expectLater(
        KingAiOfficeDocumentReader.readFile(file),
        throwsFormatException,
      );
    });

    test('rejects malformed XML and unknown entities', () async {
      final malformed = File('${temp.path}/malformed.docx');
      await _writeZip(malformed.path, <String, String>{
        'word/document.xml': '<document><p>Broken</document>',
      });
      await expectLater(
        KingAiOfficeDocumentReader.readFile(malformed),
        throwsFormatException,
      );

      final unknown = File('${temp.path}/unknown.docx');
      await _writeZip(unknown.path, <String, String>{
        'word/document.xml': '<document>Bad &unknown; entity</document>',
      });
      await expectLater(
        KingAiOfficeDocumentReader.readFile(unknown),
        throwsFormatException,
      );
    });

    test('rejects archive traversal', () async {
      final traversal = File('${temp.path}/traversal.docx');
      await _writeZip(traversal.path, <String, String>{
        '../word/document.xml': '<document>escape</document>',
      }, allowUnsafePaths: true);
      await expectLater(
        KingAiOfficeDocumentReader.readFile(traversal),
        throwsFormatException,
      );
    });

    test('enforces input, entry, aggregate and character budgets', () async {
      final file = File('${temp.path}/large.docx');
      await _writeZip(file.path, <String, String>{
        'word/document.xml':
            '<document><p>A document with enough text to exceed tiny limits</p></document>',
      });
      await expectLater(
        KingAiOfficeDocumentReader.readFile(file, maxInputBytes: 4),
        throwsStateError,
      );
      await expectLater(
        KingAiOfficeDocumentReader.readFile(file, maxEntryBytes: 4),
        throwsA(anything),
      );
      await expectLater(
        KingAiOfficeDocumentReader.readFile(file, maxTotalDecodedBytes: 4),
        throwsA(anything),
      );
      await expectLater(
        KingAiOfficeDocumentReader.readFile(file, maxCharacters: 4),
        throwsStateError,
      );
    });

    test('rejects invalid limits before opening the container', () async {
      final file = File('${temp.path}/empty.docx');
      await _writeZip(file.path, <String, String>{'word/document.xml': '<document/>'});
      await expectLater(
        KingAiOfficeDocumentReader.readFile(file, maxEntries: 0),
        throwsArgumentError,
      );
    });
  });
}

Future<void> _writeZip(
  String path,
  Map<String, String> files, {
  bool allowUnsafePaths = false,
}) async {
  final writer = await createArchiveFile(
    path,
    format: const ZipWriteFormat(),
    options: ArchiveWriteOptions(allowUnsafePaths: allowUnsafePaths),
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
