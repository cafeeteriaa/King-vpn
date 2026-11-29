import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// Bounded, non-executing text preview for source and structured text files.
/// This reader never interprets HTML, scripts, macros, or embedded commands.
class KingAiTextDocumentReader {
  KingAiTextDocumentReader._();

  static const int defaultMaxBytes = 8 * 1024 * 1024;
  static const int defaultMaxCharacters = 1500000;

  static const Set<String> supportedExtensions = <String>{
    'txt', 'text', 'md', 'markdown', 'rst', 'adoc', 'log',
    'csv', 'tsv', 'json', 'jsonl', 'ndjson', 'xml', 'html', 'htm',
    'yaml', 'yml', 'toml', 'ini', 'conf', 'cfg', 'properties',
    'srt', 'vtt', 'ass', 'ssa', 'lrc',
    'dart', 'kt', 'kts', 'java', 'py', 'js', 'jsx', 'ts', 'tsx',
    'rs', 'go', 'c', 'h', 'cc', 'cpp', 'hpp', 'cs', 'swift', 'rb',
    'php', 'sh', 'bash', 'zsh', 'bat', 'cmd', 'ps1', 'sql',
    'gradle', 'groovy', 'cmake', 'make', 'dockerfile',
    'gitignore', 'gitattributes', 'editorconfig', 'env', 'npmrc',
    'prettierrc', 'eslintrc', 'dockerignore', 'gitmodules', 'htaccess',
  };

  static bool supportsName(String name) {
    final leaf = name.replaceAll('\\', '/').split('/').last.toLowerCase();
    if (leaf.startsWith('.') && leaf.length > 1) {
      return supportedExtensions.contains(leaf.substring(1));
    }
    final dot = leaf.lastIndexOf('.');
    if (dot < 0 || dot == leaf.length - 1) {
      return const {'dockerfile', 'makefile', 'jenkinsfile', 'license', 'readme'}
          .contains(leaf);
    }
    return supportedExtensions.contains(leaf.substring(dot + 1));
  }

  static Future<String> readFile(
    File file, {
    String? name,
    int maxBytes = defaultMaxBytes,
    int maxCharacters = defaultMaxCharacters,
  }) async {
    if (maxBytes < 1 || maxCharacters < 1) {
      throw ArgumentError('Text preview limits must be positive.');
    }
    final length = await file.length();
    if (length > maxBytes) {
      throw StateError(
        'Text preview limit exceeded: $length bytes; maximum is $maxBytes.',
      );
    }
    final builder = BytesBuilder(copy: false);
    var receivedBytes = 0;
    await for (final chunk in file.openRead()) {
      receivedBytes += chunk.length;
      if (receivedBytes > maxBytes) {
        throw StateError('File grew beyond the configured text preview limit.');
      }
      builder.add(chunk);
    }
    final bytes = builder.takeBytes();
    final text = decode(bytes);
    if (text.length > maxCharacters) {
      throw StateError(
        'Text preview character limit exceeded: ${text.length}; maximum is $maxCharacters.',
      );
    }
    _rejectBinaryPayload(text);
    final extension = _extension(name ?? file.path);
    if (extension == 'json') {
      try {
        final decoded = jsonDecode(text);
        return const JsonEncoder.withIndent('  ').convert(decoded);
      } on FormatException catch (error) {
        throw FormatException('Invalid JSON document: ${error.message}');
      }
    }
    return text;
  }

  static String decode(List<int> bytes) {
    if (bytes.length >= 3 &&
        bytes[0] == 0xef &&
        bytes[1] == 0xbb &&
        bytes[2] == 0xbf) {
      return utf8.decode(bytes.sublist(3), allowMalformed: false);
    }
    if (bytes.length >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe) {
      return _decodeUtf16(bytes.sublist(2), littleEndian: true);
    }
    if (bytes.length >= 2 && bytes[0] == 0xfe && bytes[1] == 0xff) {
      return _decodeUtf16(bytes.sublist(2), littleEndian: false);
    }
    try {
      return utf8.decode(bytes, allowMalformed: false);
    } on FormatException {
      return latin1.decode(bytes);
    }
  }

  static String _decodeUtf16(
    List<int> bytes, {
    required bool littleEndian,
  }) {
    if (bytes.length.isOdd) {
      throw const FormatException('UTF-16 text has an incomplete code unit.');
    }
    final units = <int>[];
    for (var i = 0; i < bytes.length; i += 2) {
      units.add(littleEndian
          ? bytes[i] | (bytes[i + 1] << 8)
          : (bytes[i] << 8) | bytes[i + 1]);
    }
    return String.fromCharCodes(units);
  }

  static void _rejectBinaryPayload(String text) {
    if (text.contains('\u0000')) {
      throw const FormatException(
        'Binary content is not opened as text; original file is preserved.',
      );
    }
    var suspicious = 0;
    for (final rune in text.runes) {
      if ((rune < 0x20) && rune != 0x09 && rune != 0x0a && rune != 0x0d) {
        suspicious++;
      }
    }
    if (text.isNotEmpty && suspicious / text.length > 0.01) {
      throw const FormatException(
        'Content does not look like a supported text document.',
      );
    }
  }

  static String _extension(String name) {
    final leaf = name.replaceAll('\\', '/').split('/').last.toLowerCase();
    final dot = leaf.lastIndexOf('.');
    return dot < 0 ? '' : leaf.substring(dot + 1);
  }
}
