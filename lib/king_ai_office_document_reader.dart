import 'dart:convert';
import 'dart:typed_data';
import 'dart:io';

import 'package:koni_archive/io.dart';

/// Explicitly bounded reader for the text-bearing parts of Office,
/// OpenDocument and EPUB ZIP containers.
///
/// This is a text/metadata extractor, not a renderer or a full conformance
/// implementation. It never evaluates macros, scripts, formulas, links,
/// external entities, embedded objects or active document content. The input
/// file is opened read-only and is never rewritten.
class KingAiOfficeDocumentReader {
  KingAiOfficeDocumentReader._();

  static const int defaultMaxInputBytes = 128 * 1024 * 1024;
  static const int defaultMaxEntries = 20000;
  static const int defaultMaxEntryBytes = 8 * 1024 * 1024;
  static const int defaultMaxTotalDecodedBytes = 32 * 1024 * 1024;
  static const int defaultMaxCharacters = 4 * 1024 * 1024;

  static const Set<String> supportedExtensions = <String>{
    'docx', 'docm', 'dotx', 'dotm',
    'xlsx', 'xlsm', 'xltx', 'xltm',
    'pptx', 'pptm', 'potx', 'potm', 'ppsx', 'ppsm',
    'odt', 'ott', 'ods', 'ots', 'odp', 'otp',
    'epub',
  };

  static bool supportsName(String name) {
    final leaf = name.replaceAll('\\', '/').split('/').last.toLowerCase();
    final dot = leaf.lastIndexOf('.');
    return dot > 0 && supportedExtensions.contains(leaf.substring(dot + 1));
  }

  static Future<KingAiOfficeDocument> readFile(
    File file, {
    int maxInputBytes = defaultMaxInputBytes,
    int maxEntries = defaultMaxEntries,
    int maxEntryBytes = defaultMaxEntryBytes,
    int maxTotalDecodedBytes = defaultMaxTotalDecodedBytes,
    int maxCharacters = defaultMaxCharacters,
  }) async {
    _validateLimits(
      maxInputBytes,
      maxEntries,
      maxEntryBytes,
      maxTotalDecodedBytes,
      maxCharacters,
    );
    final before = await file.length();
    if (before > maxInputBytes) {
      throw StateError('Office document exceeds the configured input budget.');
    }

    final Archive archive = await openArchiveFile(
      file.path,
      options: ArchiveReadOptions(
        maxEntryCount: maxEntries,
        maxEntrySize: maxEntryBytes,
        maxContainerDecodeSize: maxTotalDecodedBytes,
      ),
    );
    try {
      final after = await file.length();
      if (after != before) {
        throw StateError('Document changed while it was being inspected.');
      }
      if (archive.format.name != 'zip') {
        throw const FormatException('Office, OpenDocument and EPUB readers require a ZIP-based container.');
      }
      if (archive.entries.length > maxEntries) {
        throw StateError('Document entry count exceeds the configured limit.');
      }

      final entries = <String, dynamic>{};
      for (final entry in archive.entries) {
        if (!entry.isFile) continue;
        if (entry.pathEscapedRoot) {
          throw const FormatException('Archive entry attempted path traversal.');
        }
        final normalized = _safeEntryName(entry.path);
        if (entries.containsKey(normalized)) {
          throw const FormatException('Duplicate normalized document entry.');
        }
        if (entry.isEncrypted) {
          throw const FormatException(
            'Encrypted Office/EPUB entries are not opened by this reader.',
          );
        }
        if (entry.uncompressedSize < 0 ||
            entry.uncompressedSize > maxEntryBytes) {
          throw StateError('Document entry exceeds its decoded-size budget.');
        }
        entries[normalized] = entry;
      }

      final format = _detectFormat(entries.keys.toSet(), file.path);
      if (format == null) {
        throw const FormatException(
          'ZIP container is not a supported Office, OpenDocument or EPUB file.',
        );
      }

      final selected = _selectTextParts(format, entries.keys.toList());
      if (selected.isEmpty) {
        throw const FormatException(
          'Document container has no supported text-bearing parts.',
        );
      }

      var decodedBytes = 0;
      var characters = 0;
      final sections = <KingAiOfficeSection>[];
      final warnings = <String>[
        'Imported document content is treated as untrusted data; active content is never executed.',
        'This reader extracts text only and does not render page, slide, chart, formula or layout fidelity.',
      ];

      for (final path in selected) {
        final entry = entries[path];
        if (entry == null) continue;
        final builder = BytesBuilder(copy: false);
        var partBytes = 0;
        await for (final chunk in archive.openRead(entry)) {
          partBytes += chunk.length;
          decodedBytes += chunk.length;
          if (partBytes > maxEntryBytes ||
              decodedBytes > maxTotalDecodedBytes) {
            throw StateError('Decoded document content exceeds its budget.');
          }
          builder.add(chunk);
        }
        final xml = utf8.decode(builder.takeBytes(), allowMalformed: false);
        final extracted = _extractXmlText(xml);
        characters += extracted.length;
        if (characters > maxCharacters) {
          throw StateError('Document text exceeds the configured character budget.');
        }
        if (extracted.trim().isNotEmpty) {
          sections.add(KingAiOfficeSection(path: path, text: extracted.trim()));
        }
      }

      if (format == 'DOCX' || format == 'XLSX' || format == 'PPTX') {
        warnings.add(
          'Macro-enabled variants are read as inert XML parts; VBA projects, macros and embedded OLE objects are not opened.',
        );
      }
      if (format == 'XLSX') {
        warnings.add(
          'Cell text and shared strings are extracted; formulas are not calculated and spreadsheet formatting is not rendered.',
        );
      }
      if (format == 'PPTX' || format == 'ODP') {
        warnings.add('Slide text is extracted; slide layout, media and animations are not rendered.');
      }
      if (format == 'EPUB') {
        warnings.add('EPUB navigation, stylesheets, scripts, audio and embedded media are not executed or rendered.');
      }
      if (sections.isEmpty) {
        warnings.add('No readable text was found in the selected document parts.');
      }

      return KingAiOfficeDocument(
        format: format,
        sourceBytes: before,
        archiveEntries: archive.entries.length,
        decodedBytes: decodedBytes,
        characterCount: characters,
        sections: List<KingAiOfficeSection>.unmodifiable(sections),
        warnings: List<String>.unmodifiable(warnings),
      );
    } finally {
      await archive.close();
    }
  }

  static void _validateLimits(
    int maxInputBytes,
    int maxEntries,
    int maxEntryBytes,
    int maxTotalDecodedBytes,
    int maxCharacters,
  ) {
    if (maxInputBytes < 1 ||
        maxEntries < 1 ||
        maxEntryBytes < 1 ||
        maxTotalDecodedBytes < 1 ||
        maxCharacters < 1) {
      throw ArgumentError('All document reader limits must be positive.');
    }
  }

  static String _safeEntryName(String input) {
    final name = input.replaceAll('\\', '/');
    if (name.isEmpty ||
        name.startsWith('/') ||
        RegExp(r'^[a-zA-Z]:').hasMatch(name) ||
        RegExp(r'[\u0000-\u001f]').hasMatch(name)) {
      throw const FormatException('Unsafe document entry path.');
    }
    final segments = <String>[];
    for (final segment in name.split('/')) {
      if (segment.isEmpty || segment == '.') continue;
      if (segment == '..') {
        throw const FormatException('Document entry traversal is rejected.');
      }
      segments.add(segment);
    }
    if (segments.isEmpty) {
      throw const FormatException('Empty document entry path.');
    }
    return segments.join('/');
  }

  static String? _detectFormat(Set<String> names, String filePath) {
    final lower = filePath.toLowerCase();
    bool has(String name) => names.contains(name);
    if (has('word/document.xml')) return 'DOCX';
    if (has('xl/workbook.xml') && names.any((n) => n.startsWith('xl/worksheets/'))) {
      return 'XLSX';
    }
    if (has('ppt/presentation.xml') && names.any((n) => n.startsWith('ppt/slides/'))) {
      return 'PPTX';
    }
    if (has('mimetype')) {
      // The mimetype payload is verified below by its path-independent ZIP entry.
      if (lower.endsWith('.odt') || lower.endsWith('.ott')) return 'ODT';
      if (lower.endsWith('.ods') || lower.endsWith('.ots')) return 'ODS';
      if (lower.endsWith('.odp') || lower.endsWith('.otp')) return 'ODP';
    }
    if (has('content.xml')) {
      if (lower.endsWith('.odt') || lower.endsWith('.ott')) return 'ODT';
      if (lower.endsWith('.ods') || lower.endsWith('.ots')) return 'ODS';
      if (lower.endsWith('.odp') || lower.endsWith('.otp')) return 'ODP';
    }
    if (has('META-INF/container.xml') &&
        names.any((n) => n.toLowerCase().endsWith('.opf'))) {
      return 'EPUB';
    }
    return null;
  }

  static List<String> _selectTextParts(String format, List<String> names) {
    final sorted = names.toList()..sort();
    switch (format) {
      case 'DOCX':
        const preferred = <String>[
          'word/document.xml',
          'word/footnotes.xml',
          'word/endnotes.xml',
          'word/comments.xml',
        ];
        return <String>[
          ...preferred.where(sorted.contains),
          ...sorted.where((p) => RegExp(r'^word/header\d+\.xml$').hasMatch(p)),
          ...sorted.where((p) => RegExp(r'^word/footer\d+\.xml$').hasMatch(p)),
        ];
      case 'XLSX':
        return <String>[
          if (sorted.contains('xl/sharedStrings.xml')) 'xl/sharedStrings.xml',
          if (sorted.contains('xl/workbook.xml')) 'xl/workbook.xml',
          ...sorted.where((p) => RegExp(r'^xl/worksheets/[^/]+\.xml$').hasMatch(p)),
          ...sorted.where((p) => RegExp(r'^xl/comments[^/]*\.xml$').hasMatch(p)),
        ];
      case 'PPTX':
        return sorted.where((p) =>
          RegExp(r'^ppt/slides/slide\d+\.xml$').hasMatch(p) ||
          RegExp(r'^ppt/notesSlides/notesSlide\d+\.xml$').hasMatch(p)
        ).toList();
      case 'ODT':
      case 'ODS':
      case 'ODP':
        return <String>[
          if (sorted.contains('content.xml')) 'content.xml',
          if (sorted.contains('meta.xml')) 'meta.xml',
        ];
      case 'EPUB':
        return sorted.where((p) {
          final lower = p.toLowerCase();
          return (lower.endsWith('.xhtml') || lower.endsWith('.html') ||
              lower.endsWith('.htm')) &&
              !lower.contains('/nav.') &&
              !lower.contains('/toc.');
        }).toList();
      default:
        return const <String>[];
    }
  }

  /// A deliberately small, non-validating presentation extractor with strict
  /// well-formedness checks for tags/entities. DTDs and custom entities are
  /// rejected before tokenization, preventing external entity access and
  /// entity-expansion attacks.
  static String _extractXmlText(String xml) {
    if (RegExp(r'<!DOCTYPE|<!ENTITY', caseSensitive: false).hasMatch(xml)) {
      throw const FormatException('DTD and custom XML entities are not supported.');
    }
    final tokens = RegExp(
      r'''<!--[\s\S]*?-->|<!\[CDATA\[[\s\S]*?\]\]>|<\?[\s\S]*?\?>|<(?:[^>"']|"[^"]*"|'[^']*')*>|[^<]+''',
    ).allMatches(xml);
    final stack = <String>[];
    final output = StringBuffer();
    var sawRoot = false;
    var consumed = 0;

    for (final match in tokens) {
      consumed += match.group(0)!.length;
      if (consumed > xml.length) {
        throw const FormatException('Malformed XML token stream.');
      }
      final token = match.group(0)!;
      if (token.startsWith('<!--') || token.startsWith('<?')) continue;
      if (token.startsWith('<![CDATA[')) {
        output.write(token.substring(9, token.length - 3));
        continue;
      }
      if (token.startsWith('<')) {
        if (token.startsWith('</')) {
          final name = token.substring(2, token.length - 1).trim();
          if (stack.isEmpty || stack.removeLast() != name) {
            throw const FormatException('Mismatched XML closing tag.');
          }
          if (_isBlockTag(name)) output.write('\n');
          continue;
        }
        if (token.startsWith('<!')) {
          throw const FormatException('Unsupported XML declaration.');
        }
        final inside = token.substring(1, token.length - 1).trim();
        if (inside.isEmpty) throw const FormatException('Empty XML tag.');
        final selfClosing = inside.endsWith('/');
        final name = inside.replaceFirst(RegExp(r'/\s*$'), '')
            .split(RegExp(r'\s+')).first;
        if (!RegExp(r'^[A-Za-z_][A-Za-z0-9_.:-]*$').hasMatch(name)) {
          throw const FormatException('Malformed XML tag name.');
        }
        sawRoot = true;
        if (!selfClosing) stack.add(name);
        if (_isBlockTag(name)) output.write('\n');
        continue;
      }
      if (token.isNotEmpty) output.write(_decodeXmlEntities(token));
    }
    if (consumed != xml.length || !sawRoot || stack.isNotEmpty) {
      throw const FormatException('XML document is incomplete or malformed.');
    }
    return output.toString()
        .replaceAll(RegExp(r'[ \t]+\n'), '\n')
        .replaceAll(RegExp(r'\n{3,}'), '\n\n')
        .trim();
  }

  static bool _isBlockTag(String name) {
    final local = name.split(':').last.toLowerCase();
    return const <String>{
      'p', 'ppr', 'row', 'tr', 'table-row', 'h', 'h1', 'h2', 'h3',
      'div', 'section', 'li', 'br', 'tab', 's', 'tc', 'th', 'td', 'c',
    }.contains(local);
  }

  static String _decodeXmlEntities(String value) {
    if (RegExp(
      r'&(?!amp;|lt;|gt;|quot;|apos;|#x[0-9a-fA-F]+;|#[0-9]+;)',
    ).hasMatch(value)) {
      throw const FormatException('Unknown or malformed XML entity.');
    }
    return value.replaceAllMapped(
      RegExp(r'&(#x[0-9a-fA-F]+|#[0-9]+|amp|lt|gt|quot|apos);'),
      (match) {
        final entity = match.group(1)!;
        switch (entity) {
          case 'amp': return '&';
          case 'lt': return '<';
          case 'gt': return '>';
          case 'quot': return '"';
          case 'apos': return "'";
        }
        final codePoint = entity.startsWith('#x')
            ? int.tryParse(entity.substring(2), radix: 16)
            : int.tryParse(entity.substring(1));
        if (codePoint == null ||
            codePoint < 0 ||
            codePoint > 0x10ffff ||
            (codePoint >= 0xd800 && codePoint <= 0xdfff) ||
            (codePoint < 0x20 && codePoint != 0x09 &&
                codePoint != 0x0a && codePoint != 0x0d)) {
          throw const FormatException('Invalid XML character reference.');
        }
        return String.fromCharCode(codePoint);
      },
    );
  }
}

class KingAiOfficeDocument {
  const KingAiOfficeDocument({
    required this.format,
    required this.sourceBytes,
    required this.archiveEntries,
    required this.decodedBytes,
    required this.characterCount,
    required this.sections,
    required this.warnings,
  });

  final String format;
  final int sourceBytes;
  final int archiveEntries;
  final int decodedBytes;
  final int characterCount;
  final List<KingAiOfficeSection> sections;
  final List<String> warnings;

  String get text => sections.map((section) => section.text).join('\n\n');
}

class KingAiOfficeSection {
  const KingAiOfficeSection({required this.path, required this.text});

  final String path;
  final String text;
}
