import 'dart:async';
import 'dart:io';
import 'dart:isolate';

import 'package:crypto/crypto.dart';
import 'package:file_picker/file_picker.dart';
import 'package:koni_archive/io.dart';
import 'package:mime/mime.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:share_plus/share_plus.dart';

import 'king_ai_media_format_registry.dart';
import 'king_ai_text_document_reader.dart';

/// Broad semantic routing categories. Unknown or unsupported formats remain
/// importable as [binary]; classification never blocks preservation.
enum KingAiFileKind { image, audio, video, document, archive, code, text, binary }

class KingAiManagedFile {
  const KingAiManagedFile({
    required this.name,
    required this.path,
    required this.sizeBytes,
    required this.mimeType,
    required this.sha256,
    required this.kind,
  });

  final String name;
  final String path;
  final int sizeBytes;
  final String mimeType;
  final String sha256;
  final KingAiFileKind kind;

  File get file => File(path);
}

class KingAiArchiveReport {
  const KingAiArchiveReport(
    this.kind,
    this.entries,
    this.localExtractionSupported,
    this.note, {
    this.passwordRequired = false,
    this.containsEncryptedEntries = false,
  });

  final String kind;
  final String note;
  final int entries;
  final bool localExtractionSupported;
  final bool passwordRequired;
  final bool containsEncryptedEntries;
}

/// Resource boundaries for archive parsing and extraction. These controls
/// protect against decompression bombs and pathological metadata; they are
/// not format allowlists and may be raised deliberately by the caller.
class KingAiArchiveLimits {
  const KingAiArchiveLimits({
    this.maxEntryCount = 50000,
    this.maxEntryBytes = 512 * 1024 * 1024,
    this.maxContainerDecodeBytes = 512 * 1024 * 1024,
    this.maxTotalExtractedBytes = 2 * 1024 * 1024 * 1024,
    this.password,
  });

  final int maxEntryCount;
  final int maxEntryBytes;
  final int maxContainerDecodeBytes;
  final int maxTotalExtractedBytes;
  final String? password;

  void validate() {
    if (maxEntryCount < 1 ||
        maxEntryBytes < 1 ||
        maxContainerDecodeBytes < 1 ||
        maxTotalExtractedBytes < 1) {
      throw ArgumentError('Archive limits must all be positive.');
    }
  }

  ArchiveReadOptions get readOptions => ArchiveReadOptions(
        maxEntryCount: maxEntryCount,
        maxEntrySize: maxEntryBytes,
        maxContainerDecodeSize: maxContainerDecodeBytes,
        password: password,
      );
}

/// KING AI's non-destructive file workspace.
///
/// Every file type is accepted for storage. Recognition selects a processor;
/// it never decides whether a file may be imported. Unknown formats remain
/// byte-for-byte exportable. Parsing, preview and extraction are explicit.
class KingAiFileVault {
  KingAiFileVault._();

  static final KingAiFileVault instance = KingAiFileVault._();

  /// Diagnostics for the most recent matching operation.
  final List<String> lastImportFailures = <String>[];
  final List<String> lastListingFailures = <String>[];

  static const String _workspaceFolder = 'king_ai/workspace';
  static const int _signatureReadLength = 4096;

  Future<Directory> get _root async {
    final support = await getApplicationSupportDirectory();
    final directory = Directory(p.join(support.path, _workspaceFolder));
    await directory.create(recursive: true);
    return directory;
  }

  /// Detects signatures first, known extensions second, and MIME last.
  /// Engineering, scientific, font and executable formats remain preserved
  /// as binary until a dedicated safe processor is registered.
  static KingAiFileKind classify(
    String name,
    String mimeType, {
    List<int>? signature,
  }) {
    final signatureCategory = signature == null
        ? null
        : KingAiMediaFormatRegistry.categoryForSignature(signature);
    final category =
        signatureCategory ?? KingAiMediaFormatRegistry.categoryForName(name);

    switch (category) {
      case 'image':
        return KingAiFileKind.image;
      case 'audio':
        return KingAiFileKind.audio;
      case 'video':
        return KingAiFileKind.video;
      case 'archive':
        return KingAiFileKind.archive;
      case 'document':
        return KingAiFileKind.document;
      case 'code':
        return KingAiFileKind.code;
      case 'text':
      case 'subtitle':
        return KingAiFileKind.text;
      case 'engineering':
      case 'data':
      case 'font':
      case 'executable':
        return KingAiFileKind.binary;
      case null:
        break;
      default:
        break;
    }

    final mime = mimeType.toLowerCase().split(';').first.trim();
    final extension = p.extension(name).toLowerCase();
    if (mime.startsWith('image/')) return KingAiFileKind.image;
    if (mime.startsWith('audio/')) return KingAiFileKind.audio;
    if (mime.startsWith('video/')) return KingAiFileKind.video;
    if (mime == 'application/pdf' ||
        mime.contains('officedocument') ||
        mime.contains('opendocument') ||
        mime == 'application/rtf') {
      return KingAiFileKind.document;
    }
    if (mime.startsWith('text/')) return KingAiFileKind.text;
    if (_archiveMime(mime)) return KingAiFileKind.archive;

    if (const {
      '.heic', '.heif', '.avif', '.psd', '.psb', '.xcf', '.raw', '.cr2',
      '.cr3', '.nef', '.arw', '.dng', '.jxl', '.jp2', '.exr', '.hdr',
    }.contains(extension)) return KingAiFileKind.image;
    if (const {
      '.mp3', '.wav', '.flac', '.aac', '.ogg', '.m4a', '.opus', '.mid',
      '.midi', '.aiff', '.wma', '.dsf', '.dff', '.ape', '.alac',
    }.contains(extension)) return KingAiFileKind.audio;
    if (const {
      '.mp4', '.mkv', '.mov', '.avi', '.webm', '.m4v', '.3gp', '.mpeg',
      '.mpg', '.wmv', '.flv', '.m2ts', '.mts', '.prores', '.hevc',
    }.contains(extension)) return KingAiFileKind.video;
    if (const {
      '.zip', '.zipx', '.rar', '.7z', '.tar', '.gz', '.bz2', '.xz',
      '.zst', '.tgz', '.tbz', '.tbz2', '.txz', '.tzst', '.cbz', '.cbr',
      '.cb7', '.cab', '.iso', '.dmg', '.apk', '.aab', '.ipa', '.jar',
      '.war', '.ear', '.deb', '.rpm', '.whl', '.nupkg',
    }.contains(extension)) return KingAiFileKind.archive;
    if (const {
      '.pdf', '.doc', '.docx', '.docm', '.odt', '.rtf', '.xls', '.xlsx',
      '.ods', '.ppt', '.pptx', '.odp', '.epub', '.mobi', '.djvu',
    }.contains(extension)) return KingAiFileKind.document;
    if (const {
      '.dart', '.kt', '.kts', '.java', '.py', '.js', '.jsx', '.ts',
      '.tsx', '.rs', '.go', '.c', '.h', '.cpp', '.hpp', '.cs', '.swift',
      '.rb', '.php', '.sh', '.bat', '.ps1', '.html', '.css', '.sql',
      '.gradle', '.properties',
    }.contains(extension)) return KingAiFileKind.code;
    if (const {
      '.txt', '.md', '.csv', '.json', '.jsonl', '.ndjson', '.xml',
      '.yaml', '.yml', '.toml', '.ini', '.log', '.srt', '.vtt', '.ass',
      '.ssa', '.lrc', '.ttml',
    }.contains(extension)) return KingAiFileKind.text;
    return KingAiFileKind.binary;
  }

  static bool _archiveMime(String mime) =>
      mime.contains('zip') ||
      mime.contains('compressed') ||
      mime.contains('x-rar') ||
      mime.contains('x-7z') ||
      mime.contains('x-tar') ||
      mime.contains('gzip') ||
      mime.contains('bzip') ||
      mime.contains('zstd');

  /// Identifies common archive containers by magic bytes. Extensions are a
  /// fallback only when a recognizable header is unavailable.
  static String detectArchiveKind(List<int> header, String name) {
    bool starts(List<int> signature) =>
        header.length >= signature.length &&
        List<int>.generate(signature.length, (i) => header[i]).toString() ==
            signature.toString();

    if (starts(const [0x50, 0x4b, 0x03, 0x04]) ||
        starts(const [0x50, 0x4b, 0x05, 0x06]) ||
        starts(const [0x50, 0x4b, 0x07, 0x08])) return 'ZIP';
    if (starts(const [0x52, 0x61, 0x72, 0x21])) return 'RAR';
    if (starts(const [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c])) return '7Z';
    if (starts(const [0x1f, 0x8b])) return 'GZIP';
    if (starts(const [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])) return 'XZ';
    if (starts(const [0x42, 0x5a, 0x68])) return 'BZIP2';
    if (starts(const [0x28, 0xb5, 0x2f, 0xfd])) return 'ZSTD';
    if (header.length >= 262 &&
        String.fromCharCodes(header.sublist(257, 262)) == 'ustar') return 'TAR';

    const fallbackKinds = <String, String>{
      '.tar': 'TAR', '.tgz': 'GZIP', '.gz': 'GZIP', '.bz2': 'BZIP2',
      '.xz': 'XZ', '.zst': 'ZSTD', '.txz': 'XZ', '.tbz': 'BZIP2',
      '.tbz2': 'BZIP2', '.tzst': 'ZSTD',
    };
    return fallbackKinds[p.extension(name).toLowerCase()] ?? 'UNKNOWN';
  }

  /// Rejects traversal, absolute paths, drive paths, controls, alternate data
  /// streams and platform-reserved path segments before extraction.
  static String safeArchiveEntryPath(String rootPath, String entryName) {
    final entry = entryName.replaceAll('\\', '/');
    if (entry.isEmpty ||
        entry.startsWith('/') ||
        entry.startsWith('//') ||
        RegExp(r'^[a-zA-Z]:').hasMatch(entry) ||
        entry.contains(':') ||
        RegExp(r'[\u0000-\u001f]').hasMatch(entry)) {
      throw const FormatException('Unsafe archive entry path');
    }

    final segments = entry.split('/');
    if (segments.any((segment) =>
        segment == '..' ||
        segment == '.' ||
        segment.isEmpty ||
        segment.endsWith(' ') ||
        segment.endsWith('.'))) {
      throw const FormatException('Unsafe archive entry path');
    }

    const reserved = <String>{
      'con', 'prn', 'aux', 'nul',
      'com1', 'com2', 'com3', 'com4', 'com5', 'com6', 'com7', 'com8', 'com9',
      'lpt1', 'lpt2', 'lpt3', 'lpt4', 'lpt5', 'lpt6', 'lpt7', 'lpt8', 'lpt9',
    };
    for (final segment in segments) {
      if (reserved.contains(segment.split('.').first.toLowerCase())) {
        throw const FormatException('Unsafe reserved archive path segment');
      }
    }

    final root = p.normalize(p.absolute(rootPath));
    final target = p.normalize(p.join(root, p.joinAll(segments)));
    if (target == root || !p.isWithin(root, target)) {
      throw const FormatException('Archive entry escapes extraction directory');
    }
    return target;
  }

  /// Every selected item is imported independently. Unknown and executable
  /// formats are accepted as data and are never launched or evaluated.
  Future<List<KingAiManagedFile>> pickAndImport() async {
    final selection = await FilePicker.platform.pickFiles(
      type: FileType.any,
      allowMultiple: true,
      withReadStream: true,
      withData: false,
    );
    if (selection == null) return const <KingAiManagedFile>[];

    final imported = <KingAiManagedFile>[];
    lastImportFailures.clear();
    for (final picked in selection.files) {
      try {
        imported.add(await importPlatformFile(picked));
      } catch (error) {
        lastImportFailures.add('${picked.name}: $error');
      }
    }
    return imported;
  }

  /// Imports one platform file via a temporary sibling and atomic rename.
  /// [maxBytes] is optional so large media and project files are not blocked
  /// by a small hard-coded preview limit.
  Future<KingAiManagedFile> importPlatformFile(
    PlatformFile picked, {
    int? maxBytes,
  }) async {
    if (maxBytes != null && maxBytes < 1) {
      throw ArgumentError.value(maxBytes, 'maxBytes', 'Must be positive');
    }
    if (maxBytes != null && picked.size > maxBytes) {
      throw StateError('Selected file exceeds the configured import budget.');
    }

    final root = await _root;
    final name = _safeLeafName(picked.name);
    final target = await _newWorkspaceFile(root, name);
    final temporary = File('${target.path}.partial');

    try {
      final Stream<List<int>> source;
      if (picked.path != null && await File(picked.path!).exists()) {
        source = File(picked.path!).openRead();
      } else if (picked.readStream != null) {
        source = picked.readStream!;
      } else if (picked.bytes != null) {
        source = Stream<List<int>>.value(picked.bytes!);
      } else {
        throw StateError('File picker returned no readable stream.');
      }

      final written = await _writeBoundedStream(
        source,
        temporary,
        maxBytes: maxBytes,
      );
      if (picked.size >= 0 && written != picked.size) {
        throw FileSystemException(
          'Imported byte count does not match picker metadata.',
          picked.name,
        );
      }
      await temporary.rename(target.path);
      return await _describe(target, name);
    } catch (_) {
      if (await temporary.exists()) await temporary.delete();
      if (await target.exists()) await target.delete();
      rethrow;
    }
  }

  static String _safeLeafName(String input) {
    final name = p.basename(input.replaceAll('\\', '/')).replaceAll(
          RegExp(r'[\u0000-\u001f]'),
          '_',
        );
    if (name.isEmpty || name == '.' || name == '..') {
      throw const FormatException('Invalid file name');
    }
    return name;
  }

  Future<File> _newWorkspaceFile(Directory root, String name) async {
    // Exclusive creation avoids timestamp collisions during concurrent imports.
    for (var attempt = 0; attempt < 32; attempt++) {
      final stamp = DateTime.now().microsecondsSinceEpoch;
      final suffix = attempt == 0 ? '' : '-$attempt';
      final candidate = File(p.join(root.path, '$stamp$suffix-$name'));
      try {
        await candidate.create(exclusive: true);
        await candidate.delete();
        return candidate;
      } on FileSystemException {
        if (attempt == 31) rethrow;
      }
    }
    throw StateError('Unable to allocate a unique workspace file name.');
  }

  static Future<int> _writeBoundedStream(
    Stream<List<int>> source,
    File destination, {
    int? maxBytes,
  }) async {
    final sink = destination.openWrite(mode: FileMode.writeOnly);
    var total = 0;
    try {
      await for (final chunk in source) {
        total += chunk.length;
        if (maxBytes != null && total > maxBytes) {
          throw StateError('Stream exceeded the configured byte budget.');
        }
        sink.add(chunk);
      }
      await sink.flush();
      await sink.close();
      return total;
    } catch (_) {
      await sink.close();
      rethrow;
    }
  }

  Future<KingAiManagedFile> _describe(File file, String name) async {
    final before = await file.stat();
    final prefixLength = before.size < _signatureReadLength
        ? before.size
        : _signatureReadLength;
    final prefix = await file
        .openRead(0, prefixLength)
        .fold<List<int>>(<int>[], (bytes, chunk) => bytes..addAll(chunk));
    final mimeType =
        lookupMimeType(name, headerBytes: prefix) ?? 'application/octet-stream';
    final digest = await sha256.bind(file.openRead()).first;
    final after = await file.stat();

    if (before.size != after.size ||
        before.modified != after.modified ||
        before.type != after.type) {
      throw FileSystemException(
        'File changed while metadata and digest were calculated.',
        file.path,
      );
    }

    return KingAiManagedFile(
      name: name,
      path: file.path,
      sizeBytes: after.size,
      mimeType: mimeType,
      sha256: digest.toString(),
      kind: classify(name, mimeType, signature: prefix),
    );
  }

  /// Lists every regular file. Hashing failure never hides an imported file.
  Future<List<KingAiManagedFile>> listFiles() async {
    final root = await _root;
    final items = <KingAiManagedFile>[];
    lastListingFailures.clear();

    await for (final entity in root.list(followLinks: false)) {
      if (entity is! File) continue;
      final storedName = p.basename(entity.path);
      final displayName =
          storedName.replaceFirst(RegExp(r'^\d+(?:-\d+)?-'), '');

      try {
        items.add(await _describe(entity, displayName));
      } catch (error) {
        lastListingFailures.add('${displayName}: $error');
        try {
          final stat = await entity.stat();
          items.add(KingAiManagedFile(
            name: displayName,
            path: entity.path,
            sizeBytes: stat.size,
            mimeType: 'application/octet-stream',
            sha256: 'unavailable',
            kind: KingAiFileKind.binary,
          ));
        } catch (statError) {
          lastListingFailures.add('${displayName} metadata: $statError');
          items.add(KingAiManagedFile(
            name: displayName,
            path: entity.path,
            sizeBytes: 0,
            mimeType: 'application/octet-stream',
            sha256: 'unavailable',
            kind: KingAiFileKind.binary,
          ));
        }
      }
    }

    items.sort((a, b) => b.path.compareTo(a.path));
    return items;
  }

  /// Reads supported source/text formats only. Other formats require their
  /// dedicated decoder or service and are never forced through UTF decoding.
  Future<String> readTextFile(KingAiManagedFile file) async {
    if (file.kind != KingAiFileKind.text &&
        file.kind != KingAiFileKind.code) {
      throw StateError(
        'This file requires a format-specific reader; it will not be decoded as plain text.',
      );
    }
    if (!KingAiTextDocumentReader.supportsName(file.name)) {
      throw StateError(
        'No safe text preview adapter is registered for ${file.name}.',
      );
    }
    return KingAiTextDocumentReader.readFile(file.file, name: file.name);
  }

  static Future<KingAiArchiveReport> inspectArchivePath(
    String archivePath, {
    KingAiArchiveLimits limits = const KingAiArchiveLimits(),
  }) async {
    limits.validate();

    final Archive archive;
    try {
      archive = await openArchiveFile(
        archivePath,
        options: limits.readOptions,
      );
    } on EncryptedArchiveException {
      return const KingAiArchiveReport(
        'LOCKED',
        0,
        false,
        'این آرشیو رمزگذاری شده است. برای بررسی یا استخراج، گذرواژه را وارد کنید.',
        passwordRequired: true,
      );
    }

    try {
      final format = archive.format.name;
      final entries = archive.entries.length;
      final encrypted = archive.entries.any((entry) => entry.isEncrypted);

      if (entries > limits.maxEntryCount) {
        return KingAiArchiveReport(
          format.toUpperCase(),
          entries,
          false,
          'Archive entry count exceeds the configured safety limit.',
        );
      }
      if (encrypted && limits.password == null) {
        return KingAiArchiveReport(
          format.toUpperCase(),
          entries,
          false,
          'این آرشیو دارای ورودی رمزگذاری‌شده است؛ برای استخراج، گذرواژه لازم است.',
          passwordRequired: true,
          containsEncryptedEntries: true,
        );
      }

      // RAR solid-folder decoding has no caller-enforceable aggregate decode
      // budget in the current decoder. Inspection remains available.
      if (format == 'rar') {
        return KingAiArchiveReport(
          'RAR',
          entries,
          false,
          'RAR headers and entries were inspected. Extraction is disabled until the decoder exposes an enforceable aggregate resource limit. The original archive is preserved.',
          containsEncryptedEntries: encrypted,
        );
      }

      return KingAiArchiveReport(
        format.toUpperCase(),
        entries,
        true,
        'Archive index inspected. Extraction enforces per-entry, aggregate and path-containment limits; the original archive remains untouched.',
        containsEncryptedEntries: encrypted,
      );
    } finally {
      await archive.close();
    }
  }

  Future<KingAiArchiveReport> inspectArchive(
    KingAiManagedFile file, {
    KingAiArchiveLimits limits = const KingAiArchiveLimits(),
  }) async {
    if (file.kind != KingAiFileKind.archive) {
      throw ArgumentError.value(file.name, 'file', 'Not an archive');
    }
    limits.validate();
    final path = file.path;
    return Isolate.run(() => inspectArchivePath(path, limits: limits));
  }

  /// Extracts into a fresh staging directory and publishes it only after every
  /// entry passes decoding, size, collision and containment checks.
  static Future<Directory> extractArchivePath(
    String archivePath,
    Directory destinationParent, {
    String? outputName,
    KingAiArchiveLimits limits = const KingAiArchiveLimits(),
  }) async {
    limits.validate();
    await destinationParent.create(recursive: true);

    final safeName = _safeLeafName(
      outputName ?? 'extracted-${DateTime.now().microsecondsSinceEpoch}',
    );
    final destination = Directory(p.join(destinationParent.path, safeName));
    final staging = Directory('${destination.path}.staging');

    if (await destination.exists() || await staging.exists()) {
      throw StateError('Extraction destination already exists.');
    }

    final archive = await openArchiveFile(
      archivePath,
      options: limits.readOptions,
    );
    var archiveClosed = false;
    var committed = false;

    Future<void> closeArchive() async {
      if (archiveClosed) return;
      archiveClosed = true;
      await archive.close();
    }

    try {
      if (archive.format.name == 'rar') {
        throw UnsupportedError(
          'RAR extraction is unavailable until aggregate solid-folder decode limits can be enforced. The original archive is unchanged.',
        );
      }
      if (archive.entries.length > limits.maxEntryCount) {
        throw StateError('Archive entry count exceeds the configured limit.');
      }

      await staging.create(recursive: false);
      final seenPaths = <String>{};
      final filePaths = <String>{};
      final directoryPaths = <String>{};
      var totalWritten = 0;

      for (final entry in archive.entries) {
        if (entry.pathEscapedRoot) {
          throw FormatException(
            'Archive entry attempted to escape its root: ${entry.path}',
          );
        }
        if (entry.path.isEmpty) continue;

        // Never materialize symlinks, hardlinks, devices, FIFOs or unknowns.
        if (entry.type != ArchiveEntryType.file &&
            entry.type != ArchiveEntryType.directory) {
          continue;
        }

        var normalizedEntryPath = entry.path.replaceAll('\\', '/');
        if (entry.type == ArchiveEntryType.directory) {
          while (normalizedEntryPath.endsWith('/')) {
            normalizedEntryPath = normalizedEntryPath.substring(
              0,
              normalizedEntryPath.length - 1,
            );
          }
        }
        if (normalizedEntryPath.isEmpty) continue;
        final outputPath =
            safeArchiveEntryPath(staging.path, normalizedEntryPath);
        final canonical = p.posix.normalize(normalizedEntryPath);
        if (canonical.isEmpty ||
            canonical == '.' ||
            canonical.startsWith('../')) {
          throw const FormatException('Invalid normalized archive path');
        }
        if (!seenPaths.add(canonical)) {
          throw FormatException('Duplicate archive entry path: $canonical');
        }

        final parents = p.posix
            .dirname(canonical)
            .split('/')
            .where((segment) => segment.isNotEmpty && segment != '.');
        var parent = '';
        for (final segment in parents) {
          parent = parent.isEmpty ? segment : '$parent/$segment';
          if (filePaths.contains(parent)) {
            throw FormatException(
              'Archive path conflicts with an existing file: $parent',
            );
          }
          directoryPaths.add(parent);
        }

        if (entry.type == ArchiveEntryType.directory) {
          if (filePaths.contains(canonical)) {
            throw FormatException(
              'Archive directory conflicts with an existing file: $canonical',
            );
          }
          directoryPaths.add(canonical);
          await Directory(outputPath).create(recursive: true);
          continue;
        }

        if (directoryPaths.contains(canonical)) {
          throw FormatException(
            'Archive file conflicts with an existing directory: $canonical',
          );
        }
        filePaths.add(canonical);

        if (entry.uncompressedSize >= 0 &&
            entry.uncompressedSize > limits.maxEntryBytes) {
          throw StateError(
            'Archive entry exceeds the per-file extraction limit: ${entry.path}',
          );
        }
        if (entry.uncompressedSize >= 0 &&
            entry.uncompressedSize >
                limits.maxTotalExtractedBytes - totalWritten) {
          throw StateError('Archive exceeds the total extraction limit.');
        }

        final output = File(outputPath);
        await output.parent.create(recursive: true);
        final sink = output.openWrite();
        var entryWritten = 0;

        try {
          Stream<List<int>> boundedEntryStream() async* {
            await for (final chunk in archive.openRead(entry)) {
              entryWritten += chunk.length;
              totalWritten += chunk.length;
              if (entryWritten > limits.maxEntryBytes) {
                throw StateError(
                  'Decoded archive entry exceeded its streaming limit: ${entry.path}',
                );
              }
              if (totalWritten > limits.maxTotalExtractedBytes) {
                throw StateError(
                  'Decoded archive exceeded its aggregate streaming limit.',
                );
              }
              yield chunk;
            }
          }

          await sink.addStream(boundedEntryStream());
          await sink.flush();
        } catch (_) {
          await sink.close();
          if (await output.exists()) await output.delete();
          rethrow;
        }
        await sink.close();

        if (entry.uncompressedSize >= 0 &&
            entryWritten != entry.uncompressedSize) {
          throw FormatException(
            'Decoded size does not match archive metadata: ${entry.path}',
          );
        }
      }

      await closeArchive();
      await staging.rename(destination.path);
      committed = true;
      return destination;
    } finally {
      await closeArchive();
      if (!committed && await staging.exists()) {
        await staging.delete(recursive: true);
      }
    }
  }

  Future<Directory> extractArchive(
    KingAiManagedFile file, {
    KingAiArchiveLimits limits = const KingAiArchiveLimits(),
  }) async {
    if (file.kind != KingAiFileKind.archive) {
      throw ArgumentError.value(file.name, 'file', 'Not an archive');
    }
    final report = await inspectArchive(file, limits: limits);
    if (!report.localExtractionSupported) {
      throw UnsupportedError(report.note);
    }

    final root = await _root;
    final sourcePath = file.path;
    final destinationPath = root.path;
    final extractedPath = await Isolate.run(() async {
      final result = await extractArchivePath(
        sourcePath,
        Directory(destinationPath),
        limits: limits,
      );
      return result.path;
    });
    return Directory(extractedPath);
  }

  /// Backward-compatible ZIP-only entry point.
  Future<Directory> extractZip(KingAiManagedFile file) async {
    final report = await inspectArchive(file);
    if (report.kind != 'ZIP') {
      throw UnsupportedError('This compatibility method accepts ZIP only.');
    }
    return extractArchive(file);
  }

  Future<ShareResult> exportFile(KingAiManagedFile file) async {
    if (!await file.file.exists()) {
      throw FileSystemException(
        'Cannot export a missing workspace file.',
        file.path,
      );
    }
    return SharePlus.instance.share(ShareParams(
      title: 'KING AI file: ${file.name}',
      files: <XFile>[
        XFile(file.path, mimeType: file.mimeType, name: file.name),
      ],
      downloadFallbackEnabled: true,
    ));
  }

  /// Saves generated output without a preview-size limit. The stream is
  /// written to a temporary file and atomically renamed after completion.
  Future<KingAiManagedFile> saveGeneratedStream({
    required String fileName,
    required Stream<List<int>> stream,
    required String mimeType,
    int? maxBytes,
  }) async {
    if (maxBytes != null && maxBytes < 1) {
      throw ArgumentError.value(maxBytes, 'maxBytes', 'Must be positive');
    }

    final root = await _root;
    final name = _safeLeafName(fileName);
    final target = await _newWorkspaceFile(root, name);
    final temporary = File('${target.path}.partial');

    try {
      await _writeBoundedStream(stream, temporary, maxBytes: maxBytes);
      await temporary.rename(target.path);
      final described = await _describe(target, name);
      final signature = await _readSignature(target);
      return KingAiManagedFile(
        name: described.name,
        path: described.path,
        sizeBytes: described.sizeBytes,
        mimeType: mimeType,
        sha256: described.sha256,
        kind: classify(name, mimeType, signature: signature),
      );
    } catch (_) {
      if (await temporary.exists()) await temporary.delete();
      if (await target.exists()) await target.delete();
      rethrow;
    }
  }

  Future<KingAiManagedFile> saveGeneratedBytes({
    required String fileName,
    required List<int> bytes,
    String? mimeType,
  }) {
    return saveGeneratedStream(
      fileName: fileName,
      stream: Stream<List<int>>.value(bytes),
      mimeType:
          mimeType ?? lookupMimeType(fileName) ?? 'application/octet-stream',
    );
  }

  static Future<List<int>> _readSignature(File file) async {
    final stat = await file.stat();
    final length =
        stat.size < _signatureReadLength ? stat.size : _signatureReadLength;
    return file
        .openRead(0, length)
        .fold<List<int>>(<int>[], (result, chunk) => result..addAll(chunk));
  }

  Future<void> deleteFile(KingAiManagedFile file) async {
    final root = await _root;
    final normalizedRoot = p.normalize(p.absolute(root.path));
    final normalizedFile = p.normalize(p.absolute(file.path));

    if (normalizedFile == normalizedRoot ||
        !p.isWithin(normalizedRoot, normalizedFile)) {
      throw StateError(
        'Refusing to delete a path outside the KING AI workspace.',
      );
    }

    final type = await FileSystemEntity.type(
      normalizedFile,
      followLinks: false,
    );
    if (type != FileSystemEntityType.file &&
        type != FileSystemEntityType.link) {
      throw FileSystemException(
        'Workspace item is not a regular file.',
        normalizedFile,
      );
    }
    await File(normalizedFile).delete();
  }
}
), '')
            : entry.path;
        if (normalizedEntryPath.isEmpty) continue;
        final outputPath =
            safeArchiveEntryPath(staging.path, normalizedEntryPath);
        final canonical =
            p.posix.normalize(normalizedEntryPath.replaceAll('\\', '/'));
        if (canonical.isEmpty ||
            canonical == '.' ||
            canonical.startsWith('../')) {
          throw const FormatException('Invalid normalized archive path');
        }
        if (!seenPaths.add(canonical)) {
          throw FormatException('Duplicate archive entry path: $canonical');
        }

        final parents = p.posix
            .dirname(canonical)
            .split('/')
            .where((segment) => segment.isNotEmpty && segment != '.');
        var parent = '';
        for (final segment in parents) {
          parent = parent.isEmpty ? segment : '$parent/$segment';
          if (filePaths.contains(parent)) {
            throw FormatException(
              'Archive path conflicts with an existing file: $parent',
            );
          }
          directoryPaths.add(parent);
        }

        if (entry.type == ArchiveEntryType.directory) {
          if (filePaths.contains(canonical)) {
            throw FormatException(
              'Archive directory conflicts with an existing file: $canonical',
            );
          }
          directoryPaths.add(canonical);
          await Directory(outputPath).create(recursive: true);
          continue;
        }

        if (directoryPaths.contains(canonical)) {
          throw FormatException(
            'Archive file conflicts with an existing directory: $canonical',
          );
        }
        filePaths.add(canonical);

        if (entry.uncompressedSize >= 0 &&
            entry.uncompressedSize > limits.maxEntryBytes) {
          throw StateError(
            'Archive entry exceeds the per-file extraction limit: ${entry.path}',
          );
        }
        if (entry.uncompressedSize >= 0 &&
            entry.uncompressedSize >
                limits.maxTotalExtractedBytes - totalWritten) {
          throw StateError('Archive exceeds the total extraction limit.');
        }

        final output = File(outputPath);
        await output.parent.create(recursive: true);
        final sink = output.openWrite();
        var entryWritten = 0;

        try {
          Stream<List<int>> boundedEntryStream() async* {
            await for (final chunk in archive.openRead(entry)) {
              entryWritten += chunk.length;
              totalWritten += chunk.length;
              if (entryWritten > limits.maxEntryBytes) {
                throw StateError(
                  'Decoded archive entry exceeded its streaming limit: ${entry.path}',
                );
              }
              if (totalWritten > limits.maxTotalExtractedBytes) {
                throw StateError(
                  'Decoded archive exceeded its aggregate streaming limit.',
                );
              }
              yield chunk;
            }
          }

          await sink.addStream(boundedEntryStream());
          await sink.flush();
        } catch (_) {
          await sink.close();
          if (await output.exists()) await output.delete();
          rethrow;
        }
        await sink.close();

        if (entry.uncompressedSize >= 0 &&
            entryWritten != entry.uncompressedSize) {
          throw FormatException(
            'Decoded size does not match archive metadata: ${entry.path}',
          );
        }
      }

      await closeArchive();
      await staging.rename(destination.path);
      committed = true;
      return destination;
    } finally {
      await closeArchive();
      if (!committed && await staging.exists()) {
        await staging.delete(recursive: true);
      }
    }
  }

  Future<Directory> extractArchive(
    KingAiManagedFile file, {
    KingAiArchiveLimits limits = const KingAiArchiveLimits(),
  }) async {
    if (file.kind != KingAiFileKind.archive) {
      throw ArgumentError.value(file.name, 'file', 'Not an archive');
    }
    final report = await inspectArchive(file, limits: limits);
    if (!report.localExtractionSupported) {
      throw UnsupportedError(report.note);
    }

    final root = await _root;
    final sourcePath = file.path;
    final destinationPath = root.path;
    final extractedPath = await Isolate.run(() async {
      final result = await extractArchivePath(
        sourcePath,
        Directory(destinationPath),
        limits: limits,
      );
      return result.path;
    });
    return Directory(extractedPath);
  }

  /// Backward-compatible ZIP-only entry point.
  Future<Directory> extractZip(KingAiManagedFile file) async {
    final report = await inspectArchive(file);
    if (report.kind != 'ZIP') {
      throw UnsupportedError('This compatibility method accepts ZIP only.');
    }
    return extractArchive(file);
  }

  Future<ShareResult> exportFile(KingAiManagedFile file) async {
    if (!await file.file.exists()) {
      throw FileSystemException(
        'Cannot export a missing workspace file.',
        file.path,
      );
    }
    return SharePlus.instance.share(ShareParams(
      title: 'KING AI file: ${file.name}',
      files: <XFile>[
        XFile(file.path, mimeType: file.mimeType, name: file.name),
      ],
      downloadFallbackEnabled: true,
    ));
  }

  /// Saves generated output without a preview-size limit. The stream is
  /// written to a temporary file and atomically renamed after completion.
  Future<KingAiManagedFile> saveGeneratedStream({
    required String fileName,
    required Stream<List<int>> stream,
    required String mimeType,
    int? maxBytes,
  }) async {
    if (maxBytes != null && maxBytes < 1) {
      throw ArgumentError.value(maxBytes, 'maxBytes', 'Must be positive');
    }

    final root = await _root;
    final name = _safeLeafName(fileName);
    final target = await _newWorkspaceFile(root, name);
    final temporary = File('${target.path}.partial');

    try {
      await _writeBoundedStream(stream, temporary, maxBytes: maxBytes);
      await temporary.rename(target.path);
      final described = await _describe(target, name);
      final signature = await _readSignature(target);
      return KingAiManagedFile(
        name: described.name,
        path: described.path,
        sizeBytes: described.sizeBytes,
        mimeType: mimeType,
        sha256: described.sha256,
        kind: classify(name, mimeType, signature: signature),
      );
    } catch (_) {
      if (await temporary.exists()) await temporary.delete();
      if (await target.exists()) await target.delete();
      rethrow;
    }
  }

  Future<KingAiManagedFile> saveGeneratedBytes({
    required String fileName,
    required List<int> bytes,
    String? mimeType,
  }) {
    return saveGeneratedStream(
      fileName: fileName,
      stream: Stream<List<int>>.value(bytes),
      mimeType:
          mimeType ?? lookupMimeType(fileName) ?? 'application/octet-stream',
    );
  }

  static Future<List<int>> _readSignature(File file) async {
    final stat = await file.stat();
    final length =
        stat.size < _signatureReadLength ? stat.size : _signatureReadLength;
    return file
        .openRead(0, length)
        .fold<List<int>>(<int>[], (result, chunk) => result..addAll(chunk));
  }

  Future<void> deleteFile(KingAiManagedFile file) async {
    final root = await _root;
    final normalizedRoot = p.normalize(p.absolute(root.path));
    final normalizedFile = p.normalize(p.absolute(file.path));

    if (normalizedFile == normalizedRoot ||
        !p.isWithin(normalizedRoot, normalizedFile)) {
      throw StateError(
        'Refusing to delete a path outside the KING AI workspace.',
      );
    }

    final type = await FileSystemEntity.type(
      normalizedFile,
      followLinks: false,
    );
    if (type != FileSystemEntityType.file &&
        type != FileSystemEntityType.link) {
      throw FileSystemException(
        'Workspace item is not a regular file.',
        normalizedFile,
      );
    }
    await File(normalizedFile).delete();
  }
}
