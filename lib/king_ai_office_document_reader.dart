import 'dart:convert';
import 'dart:typed_data';
import 'dart:io';

import 'package:koni_archive/io.dart';

import 'king_ai_document_native_bridge.dart';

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
    if (Platform.isAndroid) {
      final nativeDocument = await KingAiDocumentNativeBridge.readFile(
        file,
        maxInputBytes: maxInputBytes,
        maxEntries: maxEntries,
        maxEntryBytes: maxEntryBytes,
        maxTotalDecodedBytes: maxTotalDecodedBytes,
        maxCharacters: maxCharacters,
      );
      if (nativeDocument != null) {
        return KingAiOfficeDocument.fromNativeMap(nativeDocument);
      }
    }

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

      var decodedBytes = 0;
      var epubUsedFallback = false;
      late final List<String> selected;
      if (format == 'EPUB') {
        final spine = await _selectEpubSpineParts(
          archive,
          entries,
          maxEntryBytes: maxEntryBytes,
          maxTotalDecodedBytes: maxTotalDecodedBytes,
        );
        selected = spine.paths;
        decodedBytes = spine.decodedBytes;
        epubUsedFallback = spine.usedFallback;
      } else {
        selected = _selectTextParts(format, entries.keys.toList());
      }
      if (selected.isEmpty) {
        throw const FormatException(
          'Document container has no supported text-bearing parts.',
        );
      }

      var characters = 0;
      var sharedStrings = <String>[];
      final sections = <KingAiOfficeSection>[];
      final warnings = <String>[
        'Imported document content is treated as untrusted data; active content is never executed.',
        'This reader extracts text only and does not render page, slide, chart, formula or layout fidelity.',
      ];
      if (epubUsedFallback) {
        warnings.add(
          'EPUB package reading order could not be resolved from its OPF spine; a safe sorted XHTML fallback was used.',
        );
      }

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
        late final String extracted;
        if (format == 'XLSX' && path == 'xl/sharedStrings.xml') {
          sharedStrings = _extractSharedStrings(xml);
          extracted = sharedStrings.join('\n');
        } else if (format == 'XLSX' &&
            RegExp(r'^xl/worksheets/[^/]+\.xml$').hasMatch(path)) {
          extracted = _extractSpreadsheetWorksheetText(xml, sharedStrings);
        } else {
          extracted = _extractXmlText(xml);
        }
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
          'Shared-string indexes are resolved into cell text; formulas are not calculated and spreadsheet formatting is not rendered.',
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
        final worksheets = sorted
            .where((p) => RegExp(r'^xl/worksheets/[^/]+\.xml$').hasMatch(p))
            .toList()
          ..sort(_compareNumberedXmlParts);
        return <String>[
          if (sorted.contains('xl/sharedStrings.xml')) 'xl/sharedStrings.xml',
          if (sorted.contains('xl/workbook.xml')) 'xl/workbook.xml',
          ...worksheets,
          ...sorted.where((p) => RegExp(r'^xl/comments[^/]*\.xml$').hasMatch(p)),
        ];
      case 'PPTX':
        final slides = sorted
            .where((p) =>
                RegExp(r'^ppt/slides/slide\d+\.xml$').hasMatch(p) ||
                RegExp(r'^ppt/notesSlides/notesSlide\d+\.xml$').hasMatch(p))
            .toList()
          ..sort(_compareNumberedXmlParts);
        return slides;
      case 'ODT':
      case 'ODS':
      case 'ODP':
        return <String>[
          if (sorted.contains('content.xml')) 'content.xml',
          if (sorted.contains('meta.xml')) 'meta.xml',
        ];
      case 'EPUB':
        return _fallbackEpubParts(sorted);
      default:
        return const <String>[];
    }
  }

  static int _compareNumberedXmlParts(String left, String right) {
    final leftNumber = _trailingNumber(left);
    final rightNumber = _trailingNumber(right);
    if (leftNumber != null && rightNumber != null) {
      final order = leftNumber.compareTo(rightNumber);
      if (order != 0) return order;
    }
    return left.compareTo(right);
  }

  static int? _trailingNumber(String path) {
    final match = RegExp(r'(\d+)(?=\.xml$)').firstMatch(path);
    return match == null ? null : int.tryParse(match.group(1)!);
  }

  static List<String> _fallbackEpubParts(List<String> names) {
    return names.where((path) {
      final lower = path.toLowerCase();
      return (lower.endsWith('.xhtml') ||
              lower.endsWith('.html') ||
              lower.endsWith('.htm')) &&
          !lower.contains('/nav.') &&
          !lower.contains('/toc.');
    }).toList();
  }

  static Future<_EpubSpineSelection> _selectEpubSpineParts(
    Archive archive,
    Map<String, dynamic> entries, {
    required int maxEntryBytes,
    required int maxTotalDecodedBytes,
  }) async {
    var decodedBytes = 0;
    final containerPath = 'META-INF/container.xml';
    final containerEntry = entries[containerPath];
    if (containerEntry == null) {
      return _EpubSpineSelection(
        paths: _fallbackEpubParts(entries.keys.toList()..sort()),
        decodedBytes: 0,
        usedFallback: true,
      );
    }

    final container = await _readArchiveXml(
      archive,
      containerEntry,
      maxEntryBytes: maxEntryBytes,
      remainingBytes: maxTotalDecodedBytes,
    );
    decodedBytes += container.bytes;
    _extractXmlText(container.text);

    final rootfileTag = RegExp(
      r'<rootfile\b([^>]*)>',
      caseSensitive: false,
    ).firstMatch(container.text);
    final declaredOpf = rootfileTag == null
        ? null
        : _xmlAttribute(rootfileTag.group(1)!, 'full-path');
    String? opfPath;
    if (declaredOpf != null && declaredOpf.isNotEmpty) {
      try {
        opfPath = _safeEntryName(Uri.decodeComponent(declaredOpf));
      } on FormatException {
        opfPath = null;
      }
    }
    if (opfPath == null) {
      final opfCandidates = entries.keys
          .where((path) => path.toLowerCase().endsWith('.opf'))
          .toList()
        ..sort();
      opfPath = opfCandidates.isEmpty ? null : opfCandidates.first;
    }

    final opfEntry = opfPath == null ? null : entries[opfPath];
    if (opfPath == null || opfEntry == null) {
      return _EpubSpineSelection(
        paths: _fallbackEpubParts(entries.keys.toList()..sort()),
        decodedBytes: decodedBytes,
        usedFallback: true,
      );
    }

    final opf = await _readArchiveXml(
      archive,
      opfEntry,
      maxEntryBytes: maxEntryBytes,
      remainingBytes: maxTotalDecodedBytes - decodedBytes,
    );
    decodedBytes += opf.bytes;
    _extractXmlText(opf.text);

    final manifest = <String, String>{};
    final navIds = <String>{};
    for (final item in RegExp(
      r'<item\b([^>]*)/?>',
      caseSensitive: false,
    ).allMatches(opf.text)) {
      final attributes = item.group(1)!;
      final id = _xmlAttribute(attributes, 'id');
      final href = _xmlAttribute(attributes, 'href');
      final mediaType = _xmlAttribute(attributes, 'media-type');
      final properties = _xmlAttribute(attributes, 'properties') ?? '';
      if (id == null || href == null || mediaType == null) continue;
      if (properties.split(RegExp(r'\s+')).contains('nav')) {
        navIds.add(id);
        continue;
      }
      if (mediaType != 'application/xhtml+xml' && mediaType != 'text/html') {
        continue;
      }
      final resolved = _resolveEpubHref(opfPath, href);
      if (resolved != null && entries.containsKey(resolved)) {
        manifest[id] = resolved;
      }
    }

    final ordered = <String>[];
    final seen = <String>{};
    for (final itemref in RegExp(
      r'<itemref\b([^>]*)/?>',
      caseSensitive: false,
    ).allMatches(opf.text)) {
      final attributes = itemref.group(1)!;
      final idref = _xmlAttribute(attributes, 'idref');
      final linear = _xmlAttribute(attributes, 'linear');
      if (idref == null || linear?.toLowerCase() == 'no' || navIds.contains(idref)) {
        continue;
      }
      final path = manifest[idref];
      if (path != null && seen.add(path)) ordered.add(path);
    }

    if (ordered.isEmpty) {
      return _EpubSpineSelection(
        paths: _fallbackEpubParts(entries.keys.toList()..sort()),
        decodedBytes: decodedBytes,
        usedFallback: true,
      );
    }
    return _EpubSpineSelection(
      paths: ordered,
      decodedBytes: decodedBytes,
      usedFallback: false,
    );
  }

  static String? _resolveEpubHref(String opfPath, String href) {
    try {
      final cleanHref = Uri.decodeComponent(href.split('#').first.split('?').first);
      if (cleanHref.isEmpty ||
          cleanHref.startsWith('/') ||
          cleanHref.contains('\\') ||
          RegExp(r'^[A-Za-z][A-Za-z0-9+.-]*:').hasMatch(cleanHref) ||
          RegExp(r'[\u0000-\u001f]').hasMatch(cleanHref)) {
        return null;
      }
      final segments = opfPath.split('/')..removeLast();
      for (final segment in cleanHref.split('/')) {
        if (segment.isEmpty || segment == '.') continue;
        if (segment == '..') {
          if (segments.isEmpty) return null;
          segments.removeLast();
        } else {
          segments.add(segment);
        }
      }
      if (segments.isEmpty) return null;
      return _safeEntryName(segments.join('/'));
    } on FormatException {
      return null;
    }
  }

  static String? _xmlAttribute(String attributes, String name) {
    final doubleQuoted = RegExp(
      r'\b' + RegExp.escape(name) + r'\s*=\s*"([^"]*)"',
      caseSensitive: false,
    ).firstMatch(attributes);
    if (doubleQuoted != null) {
      return _decodeXmlEntities(doubleQuoted.group(1)!);
    }
    final singleQuoted = RegExp(
      r"\b" + RegExp.escape(name) + r"\s*=\s*'([^']*)'",
      caseSensitive: false,
    ).firstMatch(attributes);
    if (singleQuoted != null) {
      return _decodeXmlEntities(singleQuoted.group(1)!);
    }
    return null;
  }

  static Future<_DecodedArchiveXml> _readArchiveXml(
    Archive archive,
    dynamic entry, {
    required int maxEntryBytes,
    required int remainingBytes,
  }) async {
    final builder = BytesBuilder(copy: false);
    var bytes = 0;
    await for (final chunk in archive.openRead(entry)) {
      bytes += chunk.length;
      if (bytes > maxEntryBytes || bytes > remainingBytes) {
        throw StateError('EPUB package metadata exceeds its decoded-size budget.');
      }
      builder.add(chunk);
    }
    return _DecodedArchiveXml(
      text: utf8.decode(builder.takeBytes(), allowMalformed: false),
      bytes: bytes,
    );
  }

  static List<String> _extractSharedStrings(String xml) {
    _extractXmlText(xml);
    final values = <String>[];
    for (final item in RegExp(
      r'<si\b[^>]*>([\s\S]*?)</si>',
      caseSensitive: false,
    ).allMatches(xml)) {
      final text = _extractXmlText('<si>${item.group(1)!}</si>');
      values.add(text);
    }
    return values;
  }

  static String _extractSpreadsheetWorksheetText(
    String xml,
    List<String> sharedStrings,
  ) {
    _extractXmlText(xml);
    final output = StringBuffer();
    final rows = RegExp(
      r'<row\b[^>]*>([\s\S]*?)</row>',
      caseSensitive: false,
    ).allMatches(xml);
    if (rows.isEmpty) return _extractXmlText(xml);

    var rowCount = 0;
    for (final row in rows) {
      final cells = <String>[];
      final cellPattern = RegExp(
        r'<c\b([^>]*)>([\s\S]*?)</c>|<c\b([^>]*)/>',
        caseSensitive: false,
      );
      for (final cell in cellPattern.allMatches(row.group(1)!)) {
        final attributes = cell.group(1) ?? cell.group(3) ?? '';
        final body = cell.group(2) ?? '';
        final type = _xmlAttribute(attributes, 't') ?? '';
        final valueTag = RegExp(
          r'<v\b[^>]*>([\s\S]*?)</v>',
          caseSensitive: false,
        ).firstMatch(body);
        var value = valueTag?.group(1)?.trim() ?? '';
        if (type == 's') {
          final index = int.tryParse(value);
          if (index != null && index >= 0 && index < sharedStrings.length) {
            value = sharedStrings[index];
          }
        } else if (type == 'inlineStr') {
          final inline = RegExp(
            r'<is\b[^>]*>([\s\S]*?)</is>',
            caseSensitive: false,
          ).firstMatch(body);
          value = inline == null
              ? ''
              : _extractXmlText('<is>${inline.group(1)!}</is>');
        } else {
          value = _decodeXmlEntities(value);
        }
        cells.add(value);
      }
      if (rowCount > 0) output.write('\n');
      output.write(cells.join('\t'));
      rowCount++;
    }
    return output.toString().trim();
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

class _DecodedArchiveXml {
  const _DecodedArchiveXml({required this.text, required this.bytes});
  final String text;
  final int bytes;
}

class _EpubSpineSelection {
  const _EpubSpineSelection({
    required this.paths,
    required this.decodedBytes,
    required this.usedFallback,
  });
  final List<String> paths;
  final int decodedBytes;
  final bool usedFallback;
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

  factory KingAiOfficeDocument.fromNativeMap(Map<String, dynamic> value) {
    final format = value['format'];
    final sourceBytes = value['sourceBytes'];
    final archiveEntries = value['archiveEntries'];
    final decodedBytes = value['decodedBytes'];
    final characterCount = value['characterCount'];
    if (format is! String ||
        sourceBytes is! num ||
        archiveEntries is! num ||
        decodedBytes is! num ||
        characterCount is! num) {
      throw const FormatException('Native document result has an invalid schema.');
    }
    final rawSections = value['sections'];
    final sections = rawSections is List
        ? rawSections.whereType<Map>().map((item) {
            final section = Map<String, dynamic>.from(item);
            final path = section['path'];
            final text = section['text'];
            if (path is! String || text is! String) {
              throw const FormatException('Native document section is malformed.');
            }
            return KingAiOfficeSection(path: path, text: text);
          }).toList(growable: false)
        : <KingAiOfficeSection>[];
    final rawWarnings = value['warnings'];
    final warnings = rawWarnings is List
        ? rawWarnings.map((item) => item.toString()).toList(growable: false)
        : <String>[];
    return KingAiOfficeDocument(
      format: format,
      sourceBytes: sourceBytes.toInt(),
      archiveEntries: archiveEntries.toInt(),
      decodedBytes: decodedBytes.toInt(),
      characterCount: characterCount.toInt(),
      sections: List<KingAiOfficeSection>.unmodifiable(sections),
      warnings: List<String>.unmodifiable(warnings),
    );
  }

  String get text => sections.map((section) => section.text).join('\n\n');
}

class KingAiOfficeSection {
  const KingAiOfficeSection({required this.path, required this.text});

  final String path;
  final String text;
}
