import 'dart:async';
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:archive/archive.dart';
import 'package:crypto/crypto.dart';
import 'package:file_picker/file_picker.dart';
import 'package:mime/mime.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'package:share_plus/share_plus.dart';

enum KingAiFileKind { image, audio, video, document, archive, code, text, binary }

class KingAiManagedFile {
  const KingAiManagedFile({required this.name,required this.path,required this.sizeBytes,required this.mimeType,required this.sha256,required this.kind});
  final String name,path,mimeType,sha256;
  final int sizeBytes;
  final KingAiFileKind kind;
  File get file => File(path);
}

class KingAiArchiveReport {
  const KingAiArchiveReport(this.kind,this.entries,this.localExtractionSupported,this.note);
  final String kind,note;
  final int entries;
  final bool localExtractionSupported;
}

/// Original bytes are preserved; parsing and extraction are explicit capabilities.
class KingAiFileVault {
  KingAiFileVault._();
  static final instance=KingAiFileVault._();
  Future<Directory> get _root async {
    final support=await getApplicationSupportDirectory();
    final dir=Directory(p.join(support.path,'king_ai','workspace'));
    await dir.create(recursive:true);
    return dir;
  }

  static KingAiFileKind classify(String name,String mimeType) {
    final m=mimeType.toLowerCase(),e=p.extension(name).toLowerCase();
    if(m.startsWith('image/') || const {'.heic','.heif','.avif','.psd','.xcf','.raw','.cr2','.nef','.arw','.dng'}.contains(e)) return KingAiFileKind.image;
    if(m.startsWith('audio/') || const {'.mp3','.wav','.flac','.aac','.ogg','.m4a','.opus','.mid','.midi','.aiff','.wma'}.contains(e)) return KingAiFileKind.audio;
    if(m.startsWith('video/') || const {'.mp4','.mkv','.mov','.avi','.webm','.m4v','.3gp','.mpeg','.mpg','.wmv','.flv'}.contains(e)) return KingAiFileKind.video;
    if(const {'.zip','.rar','.7z','.tar','.gz','.bz2','.xz','.zst','.tgz','.tbz','.tzst'}.contains(e) || m.contains('zip') || m.contains('compressed') || m.contains('rar') || m.contains('7z')) return KingAiFileKind.archive;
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
    if(const {'.tar','.tgz','.gz','.bz2','.xz','.zst'}.contains(e)) return e.substring(1).toUpperCase();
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
    for(final picked in result.files) { files.add(await importPlatformFile(picked)); }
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
    return KingAiManagedFile(name:name,path:file.path,sizeBytes:stat.size,mimeType:mime,sha256:digest.toString(),kind:classify(name,mime));
  }

  Future<List<KingAiManagedFile>> listFiles() async {
    final root=await _root,items=<KingAiManagedFile>[];
    await for(final entity in root.list(followLinks:false)) {
      if(entity is! File || p.basename(entity.path).startsWith('.')) continue;
      try {
        final base=p.basename(entity.path);
        final name=base.replaceFirst(RegExp(r'^\d+-'),'');
        items.add(await _describe(entity,name));
      } catch (_) {}
    }
    items.sort((a,b)=>b.path.compareTo(a.path));
    return items;
  }

  Future<String> readTextFile(KingAiManagedFile file) async {
    if(file.kind!=KingAiFileKind.text && file.kind!=KingAiFileKind.code) throw StateError('A format-specific reader or remote file API is required.');
    final bytes=await file.file.readAsBytes();
    try { return utf8.decode(bytes); } on FormatException { return latin1.decode(bytes); }
  }

  Future<KingAiArchiveReport> inspectArchive(KingAiManagedFile file) async {
    if(file.kind!=KingAiFileKind.archive) throw ArgumentError.value(file.name,'file','Not an archive');
    final header=await file.file.openRead(0,16).fold<List<int>>(<int>[],(a,b)=>a..addAll(b));
    final kind=detectArchiveKind(header,file.name);
    if(kind=='ZIP') {
      final input=InputFileStream(file.path);
      try {
        final archive=ZipDecoder().decodeStream(input,verify:true,throwOnError:true);
        return KingAiArchiveReport(kind,archive.length,true,'ZIP index verified. Original archive remains untouched.');
      } finally { input.closeSync(); }
    }
    if(kind=='RAR' || kind=='7Z') return KingAiArchiveReport(kind,-1,false,'Original archive preserved. Local extraction needs a compatible decoder; it can be forwarded intact to a provider that accepts this file type.');
    return KingAiArchiveReport(kind,-1,false,'Unknown or unsupported archive. Original bytes are preserved.');
  }

  Future<Directory> extractZip(KingAiManagedFile file) async {
    final report=await inspectArchive(file);
    if(report.kind!='ZIP' || !report.localExtractionSupported) throw StateError('Only verified ZIP archives can be extracted here.');
    final root=await _root;
    final dest=Directory(p.join(root.path,'extracted-'+DateTime.now().microsecondsSinceEpoch.toString()));
    await dest.create(recursive:true);
    final input=InputFileStream(file.path);
    try {
      final archive=ZipDecoder().decodeStream(input,verify:true,throwOnError:true);
      for(final entry in archive) {
        if(entry.isSymbolicLink) continue;
        final path=safeArchiveEntryPath(dest.path,entry.name);
        if(!entry.isFile) { await Directory(path).create(recursive:true); continue; }
        final output=File(path); await output.parent.create(recursive:true);
        final sink=OutputFileStream(output.path);
        try { entry.writeContent(sink); } finally { sink.closeSync(); }
      }
      return dest;
    } finally { input.closeSync(); }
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
