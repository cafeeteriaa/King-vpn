import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';
import 'package:koni_archive/io.dart';
import 'package:crypto/crypto.dart';
import 'package:file_picker/file_picker.dart';
import 'package:mime/mime.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:share_plus/share_plus.dart';
import 'king_ai_media_format_registry.dart';
import 'king_ai_text_document_reader.dart';

enum KingAiFileKind { image, audio, video, document, archive, code, text, binary }

class KingAiManagedFile {
  const KingAiManagedFile({required this.name,required this.path,required this.sizeBytes,required this.mimeType,required this.sha256,required this.kind});
  final String name,path,mimeType,sha256;
  final int sizeBytes;
  final KingAiFileKind kind;
  File get file => File(path);
}

class KingAiArchiveReport {
  const KingAiArchiveReport(this.kind,this.entries,this.localExtractionSupported,this.note,{this.passwordRequired = false});
  final String kind,note;
  final int entries;
  final bool localExtractionSupported;
  final bool passwordRequired;
}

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

/// Original bytes are preserved; parsing and extraction are explicit capabilities.
class KingAiFileVault {
  KingAiFileVault._();
  static final instance=KingAiFileVault._();
  final List<String> lastImportFailures = <String>[];
  final List<String> lastListingFailures = <String>[];
  Future<Directory> get _root async {
    final support=await getApplicationSupportDirectory();
    final dir=Directory(p.join(support.path,'king_ai','workspace'));
    await dir.create(recursive:true);
    return dir;
  }

  static KingAiFileKind classify(String name,String mimeType,{List<int>? signature}) {
    final detectedCategory = signature == null ? null : KingAiMediaFormatRegistry.categoryForSignature(signature);
    final mediaCategory = detectedCategory ?? KingAiMediaFormatRegistry.categoryForName(name);
    if (mediaCategory == 'image') return KingAiFileKind.image;
    if (mediaCategory == 'audio') return KingAiFileKind.audio;
    if (mediaCategory == 'video') return KingAiFileKind.video;
    if (mediaCategory == 'archive') return KingAiFileKind.archive;
    if (mediaCategory == 'document') return KingAiFileKind.document;
    if (mediaCategory == 'code') return KingAiFileKind.code;
    if (mediaCategory == 'text' || mediaCategory == 'subtitle') return KingAiFileKind.text;
    final m=mimeType.toLowerCase(),e=p.extension(name).toLowerCase();
    if(m.startsWith('image/') || const {'.heic','.heif','.avif','.psd','.xcf','.raw','.cr2','.nef','.arw','.dng'}.contains(e)) return KingAiFileKind.image;
    if(m.startsWith('audio/') || const {'.mp3','.wav','.flac','.aac','.ogg','.m4a','.opus','.mid','.midi','.aiff','.wma'}.contains(e)) return KingAiFileKind.audio;
    if(m.startsWith('video/') || const {'.mp4','.mkv','.mov','.avi','.webm','.m4v','.3gp','.mpeg','.mpg','.wmv','.flv'}.contains(e)) return KingAiFileKind.video;
    if(const {'.zip','.rar','.7z','.tar','.gz','.bz2','.xz','.zst','.tgz','.tbz','.tbz2','.txz','.tzst','.cbz','.cbr','.cb7'}.contains(e) || m.contains('zip') || m.contains('compressed') || m.contains('rar') || m.contains('7z')) return KingAiFileKind.archive;
    if(const {'.pdf','.doc','.docx','.odt','.rtf','.xls','.xlsx','.ods','.ppt','.pptx','.odp','.epub'}.contains(e) || m=='application/pdf') return KingAiFileKind.document;
    if(const {'.dart','.kt','.kts','.java','.py','.js','.jsx','.ts','.tsx','.rs','.go','.c','.h','.cpp','.hpp','.cs','.swift','.rb','.php','.sh','.bat','.ps1','.html','.css','.sql','.gradle','.properties'}.contains(e)) return KingAiFileKind.code;
    if(m.startsWith('text/') || const {'.txt','.md','.csv','.json','.xml','.yaml','.yml','.toml','.ini','.log'}.contains(e)) return KingAiFileKind.text;
    return KingAiFileKind.binary;
  }

  static String detectArchiveKind(List<int> h,String name) {
    final e=p.extension(name).toLowerCase();
    if(h.length>=4 && h[0]==0x50 && h[1]==0x4b && const [0x03,0x05,0x07].contains(h[2])) return 'ZIP';
    if(h.length>=4 && h[0]==0x52 && h[1]==0x61 && h[2]==0x72 && h[3]==0x21) return 'RAR';
    if(h.length>=6 && const [0x37,0x7a,0xbc,0xaf,0x27,0x1c].asMap().entries.every((x)=>h[x.key]==x.value)) return '7Z';
    if(h.length>=2 && h[0]==0x1f && h[1]==0x8b) return 'GZIP';
    if(h.length>=6 && const [0xfd,0x37,0x7a,0x58,0x5a,0x00].asMap().entries.every((x)=>h[x.key]==x.value)) return 'XZ';
    if(h.length>=3 && h[0]==0x42 && h[1]==0x5a && h[2]==0x68) return 'BZIP2';
    if(h.length>=4 && const [0x28,0xb5,0x2f,0xfd].asMap().entries.every((x)=>h[x.key]==x.value)) return 'ZSTD';
    if(h.length>=262 && String.fromCharCodes(h.sublist(257,262))=='ustar') return 'TAR';
    if(const {'.tar','.tgz','.gz','.bz2','.xz','.zst','.txz','.tbz','.tbz2','.tzst'}.contains(e)) return e.substring(1).toUpperCase();
    return 'UNKNOWN';
  }

  static String safeArchiveEntryPath(String rootPath,String entryName) {
    final entry=entryName.replaceAll('\\','/');
    if(entry.isEmpty || entry.startsWith('/') || RegExp(r'^[a-zA-Z]:').hasMatch(entry) || entry.split('/').contains('..')) {
      throw const FormatException('Unsafe archive entry path');
    }
    final root=p.normalize(p.absolute(rootPath)),target=p.normalize(p.join(root,entry));
    if(target==root || !p.isWithin(root,target)) throw const FormatException('Archive entry escapes extraction directory');
    return target;
  }

  Future<List<KingAiManagedFile>> pickAndImport() async {
    final result=await FilePicker.platform.pickFiles(type:FileType.any,allowMultiple:true,withReadStream:true,withData:false);
    if(result==null) return const [];
    final files=<KingAiManagedFile>[];
    lastImportFailures.clear();
    // A single unreadable or malformed item must never abort the remaining
    // selections. Each failure is reported while the rest continue importing.
    for(final picked in result.files) {
      try {
        files.add(await importPlatformFile(picked));
      } catch (error) {
        lastImportFailures.add('${picked.name}: $error');
      }
    }
    return files;
  }

  Future<KingAiManagedFile> importPlatformFile(PlatformFile picked) async {
    final root=await _root;
    final name=p.basename(picked.name).replaceAll(RegExp(r'[\u0000-\u001f]'),'_');
    if(name.isEmpty || name=='.' || name=='..') throw const FormatException('Invalid file name');
    final target=File(p.join(root.path,DateTime.now().microsecondsSinceEpoch.toString()+'-'+name));
    final sink=target.openWrite();
    try {
      if(picked.path!=null && await File(picked.path!).exists()) {
        await sink.addStream(File(picked.path!).openRead());
      } else if(picked.readStream!=null) {
        await sink.addStream(picked.readStream!);
      } else if(picked.bytes!=null) {
        sink.add(picked.bytes!);
      } else {
        throw StateError('File picker returned no readable stream.');
      }
      await sink.flush();
    } catch (_) {
      await sink.close();
      if(await target.exists()) await target.delete();
      rethrow;
    }
    await sink.close();
    return _describe(target,name);
  }

  Future<KingAiManagedFile> _describe(File file,String name) async {
    final stat=await file.stat();
    final prefix=await file.openRead(0,stat.size<64?stat.size:64).fold<List<int>>(<int>[],(a,b)=>a..addAll(b));
    final mime=lookupMimeType(name,headerBytes:prefix) ?? 'application/octet-stream';
    final digest=await sha256.bind(file.openRead()).first;
    return KingAiManagedFile(name:name,path:file.path,sizeBytes:stat.size,mimeType:mime,sha256:digest.toString(),kind:classify(name,mime,signature:prefix));
  }

  Future<List<KingAiManagedFile>> listFiles() async {
    final root=await _root,items=<KingAiManagedFile>[];
    lastListingFailures.clear();
    await for(final entity in root.list(followLinks:false)) {
      if(entity is! File) continue;
      final base=p.basename(entity.path);
      final name=base.replaceFirst(RegExp(r'^\d+-'),'');
      try {
        items.add(await _describe(entity,name));
      } catch (error) {
        // Keep a visible entry even if hashing/metadata inspection fails.
        // Never silently hide an imported file because a reader failed.
        lastListingFailures.add('$name: $error');
        try {
          final stat=await entity.stat();
          items.add(KingAiManagedFile(
            name:name,path:entity.path,sizeBytes:stat.size,
            mimeType:'application/octet-stream',sha256:'unavailable',
            kind:KingAiFileKind.binary,
          ));
        } catch (statError) {
          lastListingFailures.add('$name metadata: $statError');
          items.add(KingAiManagedFile(
            name:name,path:entity.path,sizeBytes:0,
            mimeType:'application/octet-stream',sha256:'unavailable',
            kind:KingAiFileKind.binary,
          ));
        }
      }
    }
    items.sort((a,b)=>b.path.compareTo(a.path));
    return items;
  }

  Future<String> readTextFile(KingAiManagedFile file) async {
    if (file.kind != KingAiFileKind.text && file.kind != KingAiFileKind.code) {
      throw StateError('A format-specific reader or remote file API is required.');
    }
    if (file.kind == KingAiFileKind.text &&
        !KingAiTextDocumentReader.supportsName(file.name)) {
      throw StateError('No safe text preview adapter is registered for this file.');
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
      final hasEncryptedEntries = archive.entries.any((entry) => entry.isEncrypted);
      if (hasEncryptedEntries && limits.password == null) {
        return KingAiArchiveReport(
          format.toUpperCase(),
          entries,
          false,
          'این آرشیو دارای ورودی رمزگذاری‌شده است؛ برای استخراج، گذرواژه لازم است.',
          passwordRequired: true,
        );
      }
      // RAR solid-folder decoding currently has no caller-controlled aggregate
      // decode ceiling in the upstream reader. Keep RAR intact and inspectable,
      // but do not expose extraction until that safety boundary is available.
      if (format == 'rar') {
        return KingAiArchiveReport(
          'RAR',
          entries,
          false,
          'RAR headers and entries were inspected. Extraction is held back until the solid-folder decoder exposes an enforceable aggregate resource limit. The original archive is preserved.',
        );
      }
      return KingAiArchiveReport(
        format.toUpperCase(),
        entries,
        true,
        'Archive index and configured entry limits verified. Extraction is streamed; original archive remains untouched.',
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
    final sourcePath = file.path;
    final maxEntryCount = limits.maxEntryCount;
    final maxEntryBytes = limits.maxEntryBytes;
    final maxContainerDecodeBytes = limits.maxContainerDecodeBytes;
    final maxTotalExtractedBytes = limits.maxTotalExtractedBytes;
    final password = limits.password;
    return Isolate.run(
      () => inspectArchivePath(
        sourcePath,
        limits: KingAiArchiveLimits(
          maxEntryCount: maxEntryCount,
          maxEntryBytes: maxEntryBytes,
          maxContainerDecodeBytes: maxContainerDecodeBytes,
          maxTotalExtractedBytes: maxTotalExtractedBytes,
          password: password,
        ),
      ),
    );
  }

  static Future<Directory> extractArchivePath(
    String archivePath,
    Directory destinationParent, {
    String? outputName,
    KingAiArchiveLimits limits = const KingAiArchiveLimits(),
  }) async {
    limits.validate();
    await destinationParent.create(recursive: true);
    final safeName = p.basename(
      outputName ?? 'extracted-' + DateTime.now().microsecondsSinceEpoch.toString(),
    ).replaceAll(RegExp(r'[\u0000-\u001f]'), '_');
    if (safeName.isEmpty || safeName == '.' || safeName == '..') {
      throw const FormatException('Invalid extraction directory name');
    }
    final destination = Directory(p.join(destinationParent.path, safeName));
    final staging = Directory(destination.path + '.staging');
    if (await destination.exists() || await staging.exists()) {
      throw StateError('Extraction destination already exists.');
    }

    final archive = await openArchiveFile(
      archivePath,
      options: limits.readOptions,
    );
    var committed = false;
    try {
      if (archive.format.name == 'rar') {
        throw UnsupportedError(
          'RAR extraction is temporarily disabled until solid-folder aggregate decode limits can be enforced. The original archive is unchanged.',
        );
      }
      if (archive.entries.length > limits.maxEntryCount) {
        throw StateError('Archive entry count exceeds the configured limit.');
      }
      await staging.create(recursive: true);
      final seenPaths = <String>{};
      var totalWritten = 0;

      for (final entry in archive.entries) {
        if (entry.pathEscapedRoot) {
          throw FormatException('Archive entry attempted to escape its root: ${entry.path}');
        }
        if (entry.path.isEmpty) continue;

        // Never materialize symlinks, hardlinks, devices, FIFOs or unknown
        // special entries. They remain metadata in the archive only.
        if (entry.type != ArchiveEntryType.file &&
            entry.type != ArchiveEntryType.directory) {
          continue;
        }
        // Validate the original spelling before normalization so internal
        // parent segments remain rejected by the containment guard.
        final outputPath = safeArchiveEntryPath(staging.path, entry.path);
        final canonicalEntryPath = p.posix.normalize(
          entry.path.replaceAll('\\', '/'),
        );
        if (canonicalEntryPath.isEmpty || canonicalEntryPath == '.') {
          throw const FormatException('Invalid archive entry path');
        }
        if (!seenPaths.add(canonicalEntryPath)) {
          throw FormatException(
            'Duplicate normalized archive entry path: $canonicalEntryPath',
          );
        }

        if (entry.type == ArchiveEntryType.directory) {
          await Directory(outputPath).create(recursive: true);
          continue;
        }

        if (entry.uncompressedSize >= 0 &&
            entry.uncompressedSize > limits.maxEntryBytes) {
          throw StateError('Archive entry exceeds the per-file extraction limit: ${entry.path}');
        }
        if (entry.uncompressedSize >= 0 &&
            totalWritten + entry.uncompressedSize > limits.maxTotalExtractedBytes) {
          throw StateError('Archive exceeds the total extraction limit.');
        }

        final output = File(outputPath);
        await output.parent.create(recursive: true);
        final sink = output.openWrite();
        var entryWritten = 0;
        try {
          Stream<List<int>> boundedStream() async* {
            await for (final chunk in archive.openRead(entry)) {
              entryWritten += chunk.length;
              totalWritten += chunk.length;
              if (entryWritten > limits.maxEntryBytes) {
                throw StateError('Decoded archive entry exceeded its streaming limit: ${entry.path}');
              }
              if (totalWritten > limits.maxTotalExtractedBytes) {
                throw StateError('Decoded archive exceeded its total streaming limit.');
              }
              yield chunk;
            }
          }
          await sink.addStream(boundedStream());
          await sink.flush();
        } catch (_) {
          await sink.close();
          if (await output.exists()) await output.delete();
          rethrow;
        }
        await sink.close();
        if (entry.uncompressedSize >= 0 &&
            entryWritten != entry.uncompressedSize) {
          throw FormatException('Decoded size does not match archive metadata: ${entry.path}');
        }
      }

      await archive.close();
      await staging.rename(destination.path);
      committed = true;
      return destination;
    } finally {
      await archive.close();
      if (!committed && await staging.exists()) {
        await staging.delete(recursive: true);
      }
    }
  }

  Future<Directory> extractArchive(
    KingAiManagedFile file, {
    KingAiArchiveLimits limits = const KingAiArchiveLimits(),
  }) async {
    final report = await inspectArchive(file, limits: limits);
    if (!report.localExtractionSupported) {
      throw UnsupportedError(report.note);
    }
    final root = await _root;
    final sourcePath = file.path;
    final destinationPath = root.path;
    final maxEntryCount = limits.maxEntryCount;
    final maxEntryBytes = limits.maxEntryBytes;
    final maxContainerDecodeBytes = limits.maxContainerDecodeBytes;
    final maxTotalExtractedBytes = limits.maxTotalExtractedBytes;
    final password = limits.password;
    final extractedPath = await Isolate.run(() async {
      final result = await extractArchivePath(
        sourcePath,
        Directory(destinationPath),
        limits: KingAiArchiveLimits(
          maxEntryCount: maxEntryCount,
          maxEntryBytes: maxEntryBytes,
          maxContainerDecodeBytes: maxContainerDecodeBytes,
          maxTotalExtractedBytes: maxTotalExtractedBytes,
          password: password,
        ),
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

  Future<ShareResult> exportFile(KingAiManagedFile file) => SharePlus.instance.share(ShareParams(
    title:'KING AI file: '+file.name,
    files:[XFile(file.path,mimeType:file.mimeType,name:file.name)],
    downloadFallbackEnabled:true,
  ));


  Future<KingAiManagedFile> saveGeneratedStream({
    required String fileName,
    required Stream<List<int>> stream,
    required String mimeType,
  }) async {
    final root=await _root;
    final name=p.basename(fileName).replaceAll(RegExp(r'[\u0000-\u001f]'),'_');
    if(name.isEmpty||name=='.'||name=='..')throw const FormatException('Invalid output file name');
    final file=File(p.join(root.path,DateTime.now().microsecondsSinceEpoch.toString()+'-'+name));
    final sink=file.openWrite();
    try {
      await sink.addStream(stream);
      await sink.flush();
    } catch (_) {
      await sink.close();
      if(await file.exists())await file.delete();
      rethrow;
    }
    await sink.close();
    final described=await _describe(file,name);
    return KingAiManagedFile(name:described.name,path:described.path,sizeBytes:described.sizeBytes,mimeType:mimeType,sha256:described.sha256,kind:classify(name,mimeType));
  }

  Future<KingAiManagedFile> saveGeneratedBytes({required String fileName,required List<int> bytes,String? mimeType}) async {
    final root=await _root,name=p.basename(fileName).replaceAll(RegExp(r'[\u0000-\u001f]'),'_');
    if(name.isEmpty || name=='.' || name=='..') throw const FormatException('Invalid output file name');
    final file=File(p.join(root.path,DateTime.now().microsecondsSinceEpoch.toString()+'-'+name));
    await file.writeAsBytes(bytes,flush:true);
    final result=await _describe(file,name);
    if(mimeType==null || mimeType==result.mimeType) return result;
    return KingAiManagedFile(name:name,path:file.path,sizeBytes:result.sizeBytes,mimeType:mimeType,sha256:result.sha256,kind:classify(name,mimeType));
  }

  Future<void> deleteFile(KingAiManagedFile file) async {
    final root=await _root;
    if(!p.isWithin(p.normalize(p.absolute(root.path)),p.normalize(p.absolute(file.path)))) throw StateError('Refusing to delete outside the KING AI workspace.');
    await file.file.delete();
  }
}
