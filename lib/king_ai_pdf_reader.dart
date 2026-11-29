import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// Bounded, non-rendering PDF text and metadata reader.
///
/// This reader never executes JavaScript, launches links, evaluates embedded
/// files, submits forms, or modifies the source PDF. It extracts text from
/// page content streams that can be decoded safely with the supported PDF
/// filters. Unsupported encryption, filters, object streams, and font glyph
/// maps are surfaced as warnings rather than silently misrepresented.
class KingAiPdfReader {
  KingAiPdfReader._();

  static const int defaultMaxBytes = 64 * 1024 * 1024;
  static const int defaultMaxCharacters = 4 * 1024 * 1024;
  static const int defaultMaxDecodedStreamBytes = 32 * 1024 * 1024;
  static const int defaultMaxObjects = 200000;

  static Future<KingAiPdfDocument> readFile(
    File file, {
    int maxBytes = defaultMaxBytes,
    int maxCharacters = defaultMaxCharacters,
    int maxDecodedStreamBytes = defaultMaxDecodedStreamBytes,
    int maxObjects = defaultMaxObjects,
  }) async {
    _validateLimits(maxBytes, maxCharacters, maxDecodedStreamBytes, maxObjects);
    final length = await file.length();
    if (length > maxBytes) {
      throw StateError('PDF exceeds the configured input byte budget.');
    }
    final bytes = await file.readAsBytes();
    if (bytes.length > maxBytes) {
      throw StateError('PDF grew beyond the configured input byte budget.');
    }
    return readBytes(
      bytes,
      maxCharacters: maxCharacters,
      maxDecodedStreamBytes: maxDecodedStreamBytes,
      maxObjects: maxObjects,
    );
  }

  static KingAiPdfDocument readBytes(
    List<int> input, {
    int maxCharacters = defaultMaxCharacters,
    int maxDecodedStreamBytes = defaultMaxDecodedStreamBytes,
    int maxObjects = defaultMaxObjects,
  }) {
    _validateLimits(1, maxCharacters, maxDecodedStreamBytes, maxObjects);
    if (input.length < 8) {
      throw const FormatException('PDF header is missing or truncated.');
    }
    final bytes = Uint8List.fromList(input);
    final source = latin1.decode(bytes);
    if (!source.startsWith('%PDF-')) {
      throw const FormatException('File does not have a valid PDF header.');
    }
    if (!source.contains('%%EOF')) {
      throw const FormatException('PDF end-of-file marker is missing.');
    }
    final versionMatch = RegExp(r'^%PDF-(\d\.\d)').firstMatch(source);
    final version = versionMatch?.group(1);

    final encrypted = RegExp(r'/Encrypt\b').hasMatch(source);
    if (encrypted) {
      throw const FormatException(
        'Encrypted PDFs are not opened by the safe local reader.',
      );
    }

    final warnings = <String>[];
    if (RegExp(r'/Type\s*/ObjStm\b').hasMatch(source)) {
      warnings.add(
        'Compressed object streams are present; objects stored only inside '
        'object streams may not be included in this preview.',
      );
    }
    if (RegExp(r'/XFA\b').hasMatch(source)) {
      warnings.add('Dynamic XFA forms are not rendered or executed.');
    }
    if (RegExp(r'/JavaScript\b|/JS\b').hasMatch(source)) {
      warnings.add('Embedded JavaScript was ignored.');
    }
    if (RegExp(r'/EmbeddedFile\b|/Filespec\b').hasMatch(source)) {
      warnings.add('Embedded attachments are preserved but not opened.');
    }

    final objects = <int, _PdfObject>{};
    final objectPattern = RegExp(
      r'(\d+)\s+(\d+)\s+obj\b([\s\S]*?)endobj',
    );
    for (final match in objectPattern.allMatches(source)) {
      if (objects.length >= maxObjects) {
        throw StateError('PDF object count exceeds the configured limit.');
      }
      final number = int.parse(match.group(1)!);
      final body = match.group(3)!;
      objects[number] = _PdfObject(number, body);
    }
    if (objects.isEmpty) {
      throw const FormatException('PDF contains no readable indirect objects.');
    }

    final pages = _orderedPageObjects(source, objects);
    if (pages.isEmpty) {
      warnings.add(
        'No ordinary page dictionaries were found; the file may use '
        'unsupported compressed objects or an unusual PDF structure.',
      );
    }

    final infoRef = RegExp(r'/Info\s+(\d+)\s+\d+\s+R').firstMatch(source);
    final info = infoRef == null
        ? null
        : objects[int.parse(infoRef.group(1)!)];
    final title = info == null ? null : _metadataValue(info.body, 'Title');
    final author = info == null ? null : _metadataValue(info.body, 'Author');
    final subject = info == null ? null : _metadataValue(info.body, 'Subject');
    final creator = info == null ? null : _metadataValue(info.body, 'Creator');

    final text = StringBuffer();
    var decodedBytes = 0;
    for (final page in pages) {
      final refs = _pageContentReferences(page.body);
      for (final reference in refs) {
        final contentObject = objects[reference];
        if (contentObject == null) {
          warnings.add('Page references missing content object $reference.');
          continue;
        }
        final stream = _decodeStream(
          contentObject.body,
          maxDecodedBytes: maxDecodedStreamBytes,
        );
        if (stream == null) {
          warnings.add(
            'Content object $reference has no supported readable stream.',
          );
          continue;
        }
        decodedBytes += stream.length;
        if (decodedBytes > maxDecodedStreamBytes) {
          throw StateError('Total decoded PDF stream budget exceeded.');
        }
        final extracted = _extractTextOperators(latin1.decode(stream));
        if (extracted.isNotEmpty) {
          if (text.isNotEmpty) text.writeln();
          text.write(extracted);
          if (text.length > maxCharacters) {
            throw StateError('PDF text preview character budget exceeded.');
          }
        }
      }
    }

    if (RegExp(r'/ToUnicode\b').hasMatch(source)) {
      warnings.add(
        'Font ToUnicode maps are present. This preview does not apply all '
        'custom glyph maps; some non-Latin text may be incomplete.',
      );
    }
    if (text.isEmpty) {
      warnings.add(
        'No extractable text was found. The PDF may be image-only, encrypted, '
        'or use unsupported compression/font encoding.',
      );
    }

    return KingAiPdfDocument(
      version: version,
      pageCount: pages.length,
      title: title,
      author: author,
      subject: subject,
      creator: creator,
      text: text.toString(),
      warnings: List<String>.unmodifiable(warnings.toSet()),
      sourceBytes: bytes.length,
      decodedStreamBytes: decodedBytes,
    );
  }

  static List<_PdfObject> _orderedPageObjects(
    String source,
    Map<int, _PdfObject> objects,
  ) {
    final pageObjects = objects.values
        .where((object) =>
            RegExp(r'/Type\s*/Page(?!s)\b').hasMatch(object.body))
        .toList();
    if (pageObjects.isEmpty) return const <_PdfObject>[];

    final catalog = objects.values.cast<_PdfObject?>().firstWhere(
          (object) =>
              object != null &&
              RegExp(r'/Type\s*/Catalog\b').hasMatch(object.body),
          orElse: () => null,
        );
    if (catalog != null) {
      final pagesRef =
          RegExp(r'/Pages\s+(\d+)\s+\d+\s+R').firstMatch(catalog.body);
      if (pagesRef != null) {
        final ordered = <_PdfObject>[];
        final visited = <int>{};
        void visit(int number, int depth) {
          if (depth > 128 || !visited.add(number)) return;
          final object = objects[number];
          if (object == null) return;
          if (RegExp(r'/Type\s*/Page(?!s)\b').hasMatch(object.body)) {
            ordered.add(object);
            return;
          }
          final kids = RegExp(r'(\d+)\s+\d+\s+R')
              .allMatches(_arrayForKey(object.body, 'Kids') ?? '')
              .map((match) => int.parse(match.group(1)!));
          for (final child in kids) {
            visit(child, depth + 1);
          }
        }

        visit(int.parse(pagesRef.group(1)!), 0);
        if (ordered.isNotEmpty) return ordered;
      }
    }
    pageObjects.sort((a, b) => a.number.compareTo(b.number));
    return pageObjects;
  }

  static String? _arrayForKey(String body, String key) {
    final match = RegExp('/$key\\s*\\[([\\s\\S]*?)\\]')
        .firstMatch(body);
    return match?.group(1);
  }

  static List<int> _pageContentReferences(String body) {
    final array = _arrayForKey(body, 'Contents');
    if (array != null) {
      return RegExp(r'(\d+)\s+\d+\s+R')
          .allMatches(array)
          .map((match) => int.parse(match.group(1)!))
          .toList();
    }
    final single =
        RegExp(r'/Contents\s+(\d+)\s+\d+\s+R').firstMatch(body);
    return single == null ? const <int>[] : [int.parse(single.group(1)!)];
  }

  static Uint8List? _decodeStream(
    String objectBody, {
    required int maxDecodedBytes,
  }) {
    final marker = RegExp(r'\bstream\r?\n').firstMatch(objectBody);
    if (marker == null) return null;
    final end = objectBody.indexOf('endstream', marker.end);
    if (end < 0) return null;
    var payload = objectBody.substring(marker.end, end);
    if (payload.endsWith('\r\n')) {
      payload = payload.substring(0, payload.length - 2);
    } else if (payload.endsWith('\n') || payload.endsWith('\r')) {
      payload = payload.substring(0, payload.length - 1);
    }
    var data = Uint8List.fromList(latin1.encode(payload));
    if (data.length > maxDecodedBytes) {
      throw StateError('PDF stream exceeds its decoded-byte safety budget.');
    }
    final filters = <String>[];
    final filterArray = _arrayForKey(objectBody, 'Filter');
    if (filterArray != null) {
      filters.addAll(RegExp(r'/([A-Za-z0-9]+)')
          .allMatches(filterArray)
          .map((match) => match.group(1)!));
    } else {
      final filter = RegExp(r'/Filter\s*/([A-Za-z0-9]+)')
          .firstMatch(objectBody);
      if (filter != null) filters.add(filter.group(1)!);
    }

    for (final filter in filters) {
      switch (filter) {
        case 'FlateDecode':
        case 'Fl':
          try {
            data = _inflate(data, raw: true, maxBytes: maxDecodedBytes);
          } on StateError {
            rethrow;
          } catch (_) {
            try {
              data = _inflate(data, raw: false, maxBytes: maxDecodedBytes);
            } on StateError {
              rethrow;
            } catch (_) {
              return null;
            }
          }
          break;
        case 'ASCIIHexDecode':
        case 'AHx':
          data = _decodeAsciiHex(data);
          break;
        case 'ASCII85Decode':
        case 'A85':
          data = _decodeAscii85(data);
          break;
        case 'RunLengthDecode':
        case 'RL':
          data = _decodeRunLength(data);
          break;
        default:
          return null;
      }
      if (data.length > maxDecodedBytes) {
        throw StateError('Decoded PDF stream exceeds its safety budget.');
      }
    }
    return data;
  }

  static Uint8List _inflate(
    List<int> input, {
    required bool raw,
    required int maxBytes,
  }) {
    final collector = _PdfLimitedBytesSink(maxBytes);
    final decoder = ZLibDecoder(raw: raw).startChunkedConversion(collector);
    decoder.add(input);
    decoder.close();
    return collector.takeBytes();
  }

  static Uint8List _decodeAsciiHex(List<int> input) {
    final output = BytesBuilder(copy: false);
    var high = -1;
    for (final byte in input) {
      if (byte == 0x3e) break;
      final value = _hexValue(byte);
      if (value < 0) {
        if (byte == 0x09 || byte == 0x0a || byte == 0x0c ||
            byte == 0x0d || byte == 0x20) continue;
        throw const FormatException('Invalid ASCIIHex PDF stream.');
      }
      if (high < 0) {
        high = value;
      } else {
        output.addByte((high << 4) | value);
        high = -1;
      }
    }
    if (high >= 0) output.addByte(high << 4);
    return output.takeBytes();
  }

  static Uint8List _decodeAscii85(List<int> input) {
    final output = BytesBuilder(copy: false);
    final group = <int>[];
    var index = 0;
    while (index < input.length) {
      final byte = input[index++];
      if (byte == 0x7e) break; // ~>
      if (byte == 0x09 || byte == 0x0a || byte == 0x0c ||
          byte == 0x0d || byte == 0x20) continue;
      if (byte == 0x7a && group.isEmpty) {
        output.add(const [0, 0, 0, 0]);
        continue;
      }
      if (byte < 0x21 || byte > 0x75) {
        throw const FormatException('Invalid ASCII85 PDF stream.');
      }
      group.add(byte - 0x21);
      if (group.length == 5) {
        var value = 0;
        for (final digit in group) {
          value = value * 85 + digit;
        }
        if (value > 0xffffffff) {
          throw const FormatException('ASCII85 group overflows 32 bits.');
        }
        output.add([
          (value >> 24) & 0xff,
          (value >> 16) & 0xff,
          (value >> 8) & 0xff,
          value & 0xff,
        ]);
        group.clear();
      }
    }
    if (group.length == 1) {
      throw const FormatException('Truncated ASCII85 PDF stream.');
    }
    if (group.isNotEmpty) {
      final count = group.length;
      while (group.length < 5) {
        group.add(84);
      }
      var value = 0;
      for (final digit in group) {
        value = value * 85 + digit;
      }
      if (value > 0xffffffff) {
        throw const FormatException('ASCII85 tail overflows 32 bits.');
      }
      final tail = [
        (value >> 24) & 0xff,
        (value >> 16) & 0xff,
        (value >> 8) & 0xff,
        value & 0xff,
      ];
      output.add(tail.sublist(0, count - 1));
    }
    return output.takeBytes();
  }

  static Uint8List _decodeRunLength(List<int> input) {
    final output = BytesBuilder(copy: false);
    var index = 0;
    while (index < input.length) {
      final length = input[index++];
      if (length == 128) break;
      if (length < 128) {
        final count = length + 1;
        if (index + count > input.length) {
          throw const FormatException('Truncated RunLength PDF stream.');
        }
        output.add(input.sublist(index, index + count));
        index += count;
      } else {
        if (index >= input.length) {
          throw const FormatException('Truncated RunLength repeat packet.');
        }
        final value = input[index++];
        output.add(List<int>.filled(257 - length, value));
      }
    }
    return output.takeBytes();
  }

  static int _hexValue(int byte) {
    if (byte >= 0x30 && byte <= 0x39) return byte - 0x30;
    if (byte >= 0x41 && byte <= 0x46) return byte - 0x41 + 10;
    if (byte >= 0x61 && byte <= 0x66) return byte - 0x61 + 10;
    return -1;
  }

  static String _extractTextOperators(String content) {
    final output = StringBuffer();
    var index = 0;
    while (index < content.length) {
      final char = content[index];
      if (char == '(') {
        final parsed = _readLiteralString(content, index);
        index = parsed.end;
        final operator = _readOperator(content, index);
        if (operator == 'Tj' || operator == "'" || operator == '"') {
          _appendText(output, parsed.value);
        }
        continue;
      }
      if (char == '<' &&
          (index + 1 >= content.length || content[index + 1] != '<')) {
        final parsed = _readHexString(content, index);
        index = parsed.end;
        final operator = _readOperator(content, index);
        if (operator == 'Tj') _appendText(output, parsed.value);
        continue;
      }
      if (char == '[') {
        final end = _findArrayEnd(content, index);
        if (end > index) {
          final array = content.substring(index + 1, end);
          final operator = _readOperator(content, end + 1);
          if (operator == 'TJ') {
            final strings = _readArrayStrings(array);
            for (final value in strings) {
              _appendText(output, value);
            }
          }
          index = end + 1;
          continue;
        }
      }
      index++;
    }
    return output.toString().trim();
  }

  static ({String value, int end}) _readLiteralString(
    String source,
    int start,
  ) {
    final bytes = BytesBuilder(copy: false);
    var depth = 1;
    var index = start + 1;
    while (index < source.length && depth > 0) {
      final unit = source.codeUnitAt(index++);
      if (unit == 0x5c) {
        if (index >= source.length) break;
        final escaped = source.codeUnitAt(index++);
        switch (escaped) {
          case 0x6e: bytes.addByte(0x0a); break;
          case 0x72: bytes.addByte(0x0d); break;
          case 0x74: bytes.addByte(0x09); break;
          case 0x62: bytes.addByte(0x08); break;
          case 0x66: bytes.addByte(0x0c); break;
          case 0x0a: break;
          case 0x0d:
            if (index < source.length && source.codeUnitAt(index) == 0x0a) index++;
            break;
          default:
            if (escaped >= 0x30 && escaped <= 0x37) {
              var octal = escaped - 0x30;
              var consumed = 1;
              while (consumed < 3 && index < source.length) {
                final digit = source.codeUnitAt(index);
                if (digit < 0x30 || digit > 0x37) break;
                octal = (octal << 3) + digit - 0x30;
                index++;
                consumed++;
              }
              bytes.addByte(octal & 0xff);
            } else {
              bytes.addByte(escaped);
            }
        }
      } else if (unit == 0x28) {
        depth++;
        bytes.addByte(unit);
      } else if (unit == 0x29) {
        depth--;
        if (depth > 0) bytes.addByte(unit);
      } else {
        bytes.addByte(unit & 0xff);
      }
    }
    if (depth != 0) {
      throw const FormatException('Unterminated PDF literal string.');
    }
    return (value: _decodePdfBytes(bytes.takeBytes()), end: index);
  }

  static ({String value, int end}) _readHexString(
    String source,
    int start,
  ) {
    final digits = StringBuffer();
    var index = start + 1;
    while (index < source.length && source[index] != '>') {
      final c = source.codeUnitAt(index++);
      if (c == 0x09 || c == 0x0a || c == 0x0c || c == 0x0d || c == 0x20) {
        continue;
      }
      if (_hexValue(c) < 0) {
        throw const FormatException('Invalid hexadecimal PDF text string.');
      }
      digits.writeCharCode(c);
    }
    if (index >= source.length) {
      throw const FormatException('Unterminated PDF hexadecimal string.');
    }
    index++;
    var hex = digits.toString();
    if (hex.length.isOdd) hex += '0';
    final bytes = <int>[];
    for (var i = 0; i < hex.length; i += 2) {
      bytes.add(int.parse(hex.substring(i, i + 2), radix: 16));
    }
    return (value: _decodePdfBytes(bytes), end: index);
  }

  static String _decodePdfBytes(List<int> bytes) {
    if (bytes.length >= 2 && bytes[0] == 0xfe && bytes[1] == 0xff) {
      final points = <int>[];
      for (var i = 2; i + 1 < bytes.length; i += 2) {
        points.add((bytes[i] << 8) | bytes[i + 1]);
      }
      return String.fromCharCodes(points);
    }
    if (bytes.length >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe) {
      final points = <int>[];
      for (var i = 2; i + 1 < bytes.length; i += 2) {
        points.add(bytes[i] | (bytes[i + 1] << 8));
      }
      return String.fromCharCodes(points);
    }
    return latin1.decode(bytes);
  }

  static int _findArrayEnd(String source, int start) {
    var depth = 0;
    var index = start;
    var inLiteral = false;
    var literalDepth = 0;
    while (index < source.length) {
      final c = source[index];
      if (inLiteral) {
        if (c.codeUnitAt(0) == 0x5c) {
          index += 2;
          continue;
        }
        if (c == '(') literalDepth++;
        if (c == ')') {
          literalDepth--;
          if (literalDepth == 0) inLiteral = false;
        }
      } else if (c == '(') {
        inLiteral = true;
        literalDepth = 1;
      } else if (c == '[') {
        depth++;
      } else if (c == ']') {
        depth--;
        if (depth == 0) return index;
      }
      index++;
    }
    return -1;
  }

  static List<String> _readArrayStrings(String source) {
    final values = <String>[];
    var index = 0;
    while (index < source.length) {
      if (source[index] == '(') {
        final parsed = _readLiteralString(source, index);
        values.add(parsed.value);
        index = parsed.end;
      } else if (source[index] == '<' &&
          (index + 1 >= source.length || source[index + 1] != '<')) {
        final parsed = _readHexString(source, index);
        values.add(parsed.value);
        index = parsed.end;
      } else {
        index++;
      }
    }
    return values;
  }

  static String? _readOperator(String source, int start) {
    var index = start;
    while (index < source.length && _isWhite(source.codeUnitAt(index))) {
      index++;
    }
    for (final candidate in const ['Tj', 'TJ', "'", '"']) {
      if (source.startsWith(candidate, index)) {
        final end = index + candidate.length;
        if (end == source.length || _isDelimiter(source.codeUnitAt(end))) {
          return candidate;
        }
      }
    }
    return null;
  }

  static bool _isWhite(int c) =>
      c == 0x00 || c == 0x09 || c == 0x0a ||
      c == 0x0c || c == 0x0d || c == 0x20;

  static bool _isDelimiter(int c) =>
      _isWhite(c) || c == 0x28 || c == 0x29 || c == 0x3c ||
      c == 0x3e || c == 0x5b || c == 0x5d || c == 0x7b ||
      c == 0x7d || c == 0x2f || c == 0x25;

  static void _appendText(StringBuffer output, String value) {
    if (value.isEmpty) return;
    if (output.isNotEmpty) output.write(' ');
    output.write(value);
  }

  static String? _metadataValue(String body, String key) {
    final match = RegExp('/$key\\s*(\\((?:\\\\.|[^\\\\)])*\\)|<[^>]*>)')
        .firstMatch(body);
    if (match == null) return null;
    final token = match.group(1)!;
    try {
      if (token.startsWith('(')) {
        return _readLiteralString(token, 0).value;
      }
      return _readHexString(token, 0).value;
    } on FormatException {
      return null;
    }
  }

  static void _validateLimits(
    int maxBytes,
    int maxCharacters,
    int maxDecodedStreamBytes,
    int maxObjects,
  ) {
    if (maxBytes < 1 ||
        maxCharacters < 1 ||
        maxDecodedStreamBytes < 1 ||
        maxObjects < 1) {
      throw ArgumentError('PDF reader resource limits must be positive.');
    }
  }
}

class KingAiPdfDocument {
  const KingAiPdfDocument({
    required this.version,
    required this.pageCount,
    required this.title,
    required this.author,
    required this.subject,
    required this.creator,
    required this.text,
    required this.warnings,
    required this.sourceBytes,
    required this.decodedStreamBytes,
  });

  final String? version;
  final int pageCount;
  final String? title;
  final String? author;
  final String? subject;
  final String? creator;
  final String text;
  final List<String> warnings;
  final int sourceBytes;
  final int decodedStreamBytes;

  bool get hasExtractedText => text.trim().isNotEmpty;
  bool get hasWarnings => warnings.isNotEmpty;
}

class _PdfObject {
  const _PdfObject(this.number, this.body);
  final int number;
  final String body;
}

class _PdfLimitedBytesSink implements Sink<List<int>> {
  _PdfLimitedBytesSink(this.maxBytes);
  final int maxBytes;
  final BytesBuilder _builder = BytesBuilder(copy: false);
  int _length = 0;
  bool _closed = false;

  @override
  void add(List<int> chunk) {
    if (_closed) throw StateError('PDF decoder output sink is closed.');
    _length += chunk.length;
    if (_length > maxBytes) {
      throw StateError('Inflated PDF stream exceeds its safety budget.');
    }
    _builder.add(chunk);
  }

  @override
  void close() {
    _closed = true;
  }

  Uint8List takeBytes() => _builder.takeBytes();
}
