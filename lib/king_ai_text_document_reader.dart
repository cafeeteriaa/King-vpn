import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

/// Safe, bounded text inspection for source, configuration and structured
/// documents. This class never evaluates code, scripts, macros, HTML or XML.
///
/// The byte and character budgets are explicit resource controls, not format
/// restrictions. Callers may choose larger budgets when their device/runtime
/// can safely support them. The original file is never modified.
class KingAiTextDocumentReader {
  KingAiTextDocumentReader._();

  static const int defaultMaxBytes = 8 * 1024 * 1024;
  static const int defaultMaxCharacters = 1500000;

  static const Set<String> supportedExtensions = <String>{
    // Human-readable documents and data.
    'txt', 'text', 'md', 'markdown', 'mdown', 'mkd', 'rst', 'adoc',
    'asciidoc', 'org', 'tex', 'bib', 'log', 'out', 'err',
    'csv', 'tsv', 'psv', 'ssv', 'json', 'jsonl', 'ndjson',
    'xml', 'html', 'htm', 'xhtml', 'svg', 'yaml', 'yml', 'toml',
    'ini', 'conf', 'config', 'cfg', 'properties', 'plist',
    'srt', 'vtt', 'ass', 'ssa', 'lrc', 'sbv', 'sub', 'ttml',

    // Programming and scripting languages.
    'dart', 'kt', 'kts', 'java', 'py', 'pyi', 'pyw', 'ipynb',
    'js', 'mjs', 'cjs', 'jsx', 'ts', 'mts', 'cts', 'tsx',
    'rs', 'go', 'c', 'h', 'cc', 'hh', 'cpp', 'cxx', 'hpp', 'hxx',
    'cs', 'fs', 'fsx', 'vb', 'swift', 'm', 'mm', 'rb', 'rake',
    'php', 'phtml', 'pl', 'pm', 'lua', 'r', 'jl', 'ex', 'exs',
    'erl', 'hrl', 'hs', 'lhs', 'scala', 'sc', 'clj', 'cljs',
    'cljc', 'edn', 'groovy', 'gvy', 'gradle', 'sql', 'prisma',
    'sh', 'bash', 'zsh', 'fish', 'ksh', 'csh', 'bat', 'cmd',
    'ps1', 'psm1', 'psd1', 'awk', 'sed', 'tcl', 'pl6', 'raku',
    'asm', 's', 'v', 'sv', 'vh', 'vhd', 'vhdl', 'ino',

    // Web, API, schema and interface description.
    'css', 'scss', 'sass', 'less', 'styl', 'vue', 'svelte',
    'astro', 'graphql', 'gql', 'proto', 'thrift', 'wsdl',
    'openapi', 'avsc', 'wasm',

    // Build, infrastructure and deployment.
    'cmake', 'mk', 'make', 'mak', 'ninja', 'bazel', 'bzl',
    'tf', 'tfvars', 'hcl', 'nix', 'dockerfile', 'containerfile',
    'pom', 'sbt', 'lock', 'sum', 'mod',

    // Common tool and project dotfile suffixes.
    'gitignore', 'gitattributes', 'gitmodules', 'gitconfig',
    'dockerignore', 'editorconfig', 'env', 'npmrc', 'yarnrc',
    'prettierrc', 'eslintrc', 'eslintignore', 'stylelintrc',
    'babelrc', 'browserslistrc', 'nvmrc', 'node-version',
    'python-version', 'ruby-version', 'tool-versions',
    'npmignore', 'flowconfig', 'browserslist',
  };

  static const Set<String> _extensionlessNames = <String>{
    'dockerfile', 'containerfile', 'makefile', 'gnumakefile',
    'bsdmakefile', 'jenkinsfile', 'license', 'licence', 'copying',
    'notice', 'readme', 'changelog', 'changes', 'contributing',
    'code_of_conduct', 'security', 'authors', 'contributors',
    'procfile', 'brewfile', 'gemfile', 'rakefile', 'guardfile',
    'vagrantfile', 'justfile', 'taskfile', 'cargoconfig',
    'requirements', 'pipfile', 'poetry',
  };

  static const Set<String> _dotfilePrefixes = <String>{
    '.env', '.prettierrc', '.eslintrc', '.stylelintrc',
    '.babelrc', '.yarnrc', '.npmrc',
  };

  /// Recognizes ordinary extensions and well-known extensionless files.
  /// Matching is case-insensitive and uses the basename only.
  static bool supportsName(String name) {
    final leaf = _leafName(name);
    if (leaf.isEmpty || leaf == '.' || leaf == '..') return false;
    if (_extensionlessNames.contains(leaf)) return true;

    for (final prefix in _dotfilePrefixes) {
      if (leaf == prefix || leaf.startsWith('$prefix.')) return true;
    }

    if (leaf.startsWith('.') && leaf.length > 1) {
      final dotless = leaf.substring(1);
      if (supportedExtensions.contains(dotless)) return true;
      final dot = dotless.lastIndexOf('.');
      if (dot >= 0 &&
          supportedExtensions.contains(dotless.substring(dot + 1))) {
        return true;
      }
    }

    final firstDot = leaf.indexOf('.');
    if (firstDot > 0 &&
        _extensionlessNames.contains(leaf.substring(0, firstDot))) {
      return true;
    }
    return supportedExtensions.contains(_extension(leaf));
  }

  /// Reads a text file without modifying it.
  ///
  /// The stream is checked while reading as well as against the initial file
  /// size, so a file that grows during preview cannot bypass [maxBytes].
  /// JSON is parsed and formatted; JSON Lines is validated record-by-record
  /// while preserving its one-record-per-line representation.
  static Future<String> readFile(
    File file, {
    String? name,
    int maxBytes = defaultMaxBytes,
    int maxCharacters = defaultMaxCharacters,
    bool prettyPrintJson = true,
    bool validateJsonLines = true,
    bool rejectBinary = true,
  }) async {
    _validateLimits(maxBytes, maxCharacters);

    final initialLength = await file.length();
    if (initialLength > maxBytes) {
      throw StateError(
        'Text preview byte budget exceeded: ' +
        initialLength.toString() +
        ' bytes; configured maximum is ' +
        maxBytes.toString() +
        '.',
      );
    }

    final builder = BytesBuilder(copy: false);
    var receivedBytes = 0;
    await for (final chunk in file.openRead()) {
      receivedBytes += chunk.length;
      if (receivedBytes > maxBytes) {
        throw StateError(
          'File grew beyond the configured text preview byte budget.',
        );
      }
      builder.add(chunk);
    }

    final bytes = builder.takeBytes();
    final text = decode(bytes);
    if (text.length > maxCharacters) {
      throw StateError(
        'Text preview character budget exceeded: ' +
        text.length.toString() +
        '; configured maximum is ' +
        maxCharacters.toString() +
        '.',
      );
    }

    if (rejectBinary) _rejectBinaryPayload(text);

    final extension = _extension(name ?? file.path);
    if (extension == 'json') {
      try {
        final decoded = jsonDecode(text);
        return prettyPrintJson
            ? const JsonEncoder.withIndent('  ').convert(decoded)
            : text;
      } on FormatException catch (error) {
        throw FormatException('Invalid JSON document: ' + error.message);
      }
    }

    if (validateJsonLines && const {'jsonl', 'ndjson'}.contains(extension)) {
      _validateJsonLines(text);
    }
    return text;
  }

  /// Decodes BOM-marked UTF-8/16/32, strict UTF-8, then a lossless Latin-1
  /// fallback for legacy single-byte text. Invalid UTF-16/32 is rejected.
  static String decode(List<int> bytes) {
    if (_hasPrefix(bytes, const [0x00, 0x00, 0xfe, 0xff])) {
      return _decodeUtf32(bytes.sublist(4), littleEndian: false);
    }
    if (_hasPrefix(bytes, const [0xff, 0xfe, 0x00, 0x00])) {
      return _decodeUtf32(bytes.sublist(4), littleEndian: true);
    }
    if (_hasPrefix(bytes, const [0xef, 0xbb, 0xbf])) {
      return utf8.decode(bytes.sublist(3), allowMalformed: false);
    }
    if (_hasPrefix(bytes, const [0xff, 0xfe])) {
      return _decodeUtf16(bytes.sublist(2), littleEndian: true);
    }
    if (_hasPrefix(bytes, const [0xfe, 0xff])) {
      return _decodeUtf16(bytes.sublist(2), littleEndian: false);
    }

    try {
      return utf8.decode(bytes, allowMalformed: false);
    } on FormatException {
      return latin1.decode(bytes);
    }
  }

  static bool _hasPrefix(List<int> bytes, List<int> prefix) {
    if (bytes.length < prefix.length) return false;
    for (var index = 0; index < prefix.length; index++) {
      if (bytes[index] != prefix[index]) return false;
    }
    return true;
  }

  static String _decodeUtf16(
    List<int> bytes, {
    required bool littleEndian,
  }) {
    if (bytes.length.isOdd) {
      throw const FormatException('UTF-16 text has an incomplete code unit.');
    }

    final codePoints = <int>[];
    for (var index = 0; index < bytes.length; index += 2) {
      final first = littleEndian
          ? bytes[index] | (bytes[index + 1] << 8)
          : (bytes[index] << 8) | bytes[index + 1];

      if (first >= 0xd800 && first <= 0xdbff) {
        if (index + 3 >= bytes.length) {
          throw const FormatException(
            'UTF-16 text ends with an unpaired high surrogate.',
          );
        }
        final second = littleEndian
            ? bytes[index + 2] | (bytes[index + 3] << 8)
            : (bytes[index + 2] << 8) | bytes[index + 3];
        if (second < 0xdc00 || second > 0xdfff) {
          throw const FormatException(
            'UTF-16 text contains an invalid surrogate pair.',
          );
        }
        codePoints.add(
          0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00),
        );
        index += 2;
      } else if (first >= 0xdc00 && first <= 0xdfff) {
        throw const FormatException(
          'UTF-16 text contains an unpaired low surrogate.',
        );
      } else {
        codePoints.add(first);
      }
    }
    return String.fromCharCodes(codePoints);
  }

  static String _decodeUtf32(
    List<int> bytes, {
    required bool littleEndian,
  }) {
    if (bytes.length % 4 != 0) {
      throw const FormatException('UTF-32 text has an incomplete code point.');
    }

    final codePoints = <int>[];
    for (var index = 0; index < bytes.length; index += 4) {
      final value = littleEndian
          ? bytes[index] |
              (bytes[index + 1] << 8) |
              (bytes[index + 2] << 16) |
              (bytes[index + 3] << 24)
          : (bytes[index] << 24) |
              (bytes[index + 1] << 16) |
              (bytes[index + 2] << 8) |
              bytes[index + 3];

      if (value < 0 || value > 0x10ffff ||
          (value >= 0xd800 && value <= 0xdfff)) {
        throw const FormatException(
          'UTF-32 text contains an invalid Unicode scalar value.',
        );
      }
      codePoints.add(value);
    }
    return String.fromCharCodes(codePoints);
  }

  static void _validateJsonLines(String text) {
    final lines = const LineSplitter().convert(text);
    for (var index = 0; index < lines.length; index++) {
      final line = lines[index].trim();
      if (line.isEmpty) continue;
      try {
        jsonDecode(line);
      } on FormatException catch (error) {
        throw FormatException(
          'Invalid JSON Lines record at line ' +
          (index + 1).toString() +
          ': ' +
          error.message,
        );
      }
    }
  }

  static void _rejectBinaryPayload(String text) {
    if (text.contains('\u0000')) {
      throw const FormatException(
        'Binary content is not opened as text; original file is preserved.',
      );
    }

    var suspicious = 0;
    var runeCount = 0;
    for (final rune in text.runes) {
      runeCount++;
      if (rune < 0x20 && rune != 0x09 && rune != 0x0a && rune != 0x0d) {
        suspicious++;
      }
    }

    if (runeCount > 0 && suspicious / runeCount > 0.01) {
      throw const FormatException(
        'Content does not look like a supported text document.',
      );
    }
  }

  static void _validateLimits(int maxBytes, int maxCharacters) {
    if (maxBytes < 1 || maxCharacters < 1) {
      throw ArgumentError('Text preview budgets must be positive.');
    }
  }

  static String _leafName(String name) =>
      name.replaceAll('\\', '/').split('/').last.toLowerCase();

  static String _extension(String name) {
    final leaf = _leafName(name);
    final dot = leaf.lastIndexOf('.');
    return dot <= 0 || dot == leaf.length - 1
        ? ''
        : leaf.substring(dot + 1);
  }
}
