import 'package:flutter_test/flutter_test.dart';
import '../lib/king_ai_file_vault.dart';
import '../lib/king_ai_media_format_registry.dart';
void main(){
 group('KING AI universal file intake',(){
  test('classifies media, office, archives and unknown files',(){
   expect(KingAiFileVault.classify('photo.heic','application/octet-stream'),KingAiFileKind.image);
   expect(KingAiFileVault.classify('movie.mkv','application/octet-stream'),KingAiFileKind.video);
   expect(KingAiFileVault.classify('song.flac','application/octet-stream'),KingAiFileKind.audio);
   expect(KingAiFileVault.classify('report.pdf','application/pdf'),KingAiFileKind.document);
   expect(KingAiFileVault.classify('slides.pptx','application/octet-stream'),KingAiFileKind.document);
   expect(KingAiFileVault.classify('project.dart','application/octet-stream'),KingAiFileKind.code);
   expect(KingAiFileVault.classify('comic.cbz','application/octet-stream'),KingAiFileKind.archive);
   expect(KingAiFileVault.classify('comic.cbr','application/octet-stream'),KingAiFileKind.archive);
   expect(KingAiFileVault.classify('backup.cb7','application/octet-stream'),KingAiFileKind.archive);
   expect(KingAiFileVault.classify('unknown.blob','application/octet-stream'),KingAiFileKind.binary);
  });
  test('detects ZIP, RAR and 7Z signatures',(){
   expect(KingAiFileVault.detectArchiveKind([0x50,0x4b,0x03,0x04],'a.bin'),'ZIP');
   expect(KingAiFileVault.detectArchiveKind([0x52,0x61,0x72,0x21,0x1a,0x07],'a.bin'),'RAR');
   expect(KingAiFileVault.detectArchiveKind([0x37,0x7a,0xbc,0xaf,0x27,0x1c],'a.bin'),'7Z');
  });
  test('rejects zip-slip and absolute paths',(){
   expect(()=>KingAiFileVault.safeArchiveEntryPath('/tmp/king','../escape.txt'),throwsFormatException);
   expect(()=>KingAiFileVault.safeArchiveEntryPath('/tmp/king','/absolute.txt'),throwsFormatException);
   expect(()=>KingAiFileVault.safeArchiveEntryPath('/tmp/king',r'C:\outside.txt'),throwsFormatException);
   expect(KingAiFileVault.safeArchiveEntryPath('/tmp/king','folder/file.txt'),'/tmp/king/folder/file.txt');
  });

  test('recognizes broad multimedia extensions', () {
    expect(KingAiMediaFormatRegistry.categoryForName('camera.CR3'), 'image');
    expect(KingAiMediaFormatRegistry.categoryForName('artwork.psd'), 'image');
    expect(KingAiMediaFormatRegistry.categoryForName('track.dsf'), 'audio');
    expect(KingAiMediaFormatRegistry.categoryForName('voice.opus'), 'audio');
    expect(KingAiMediaFormatRegistry.categoryForName('movie.prores'), 'video');
    expect(KingAiMediaFormatRegistry.categoryForName('clip.m2ts'), 'video');
    expect(KingAiMediaFormatRegistry.categoryForName('captions.srt'), 'subtitle');
  });
  test('routes media classification before generic MIME fallback', () {
    expect(KingAiFileVault.classify('camera.cr3','application/octet-stream'),KingAiFileKind.image);
    expect(KingAiFileVault.classify('recording.opus','application/octet-stream'),KingAiFileKind.audio);
    expect(KingAiFileVault.classify('movie.prores','application/octet-stream'),KingAiFileKind.video);
  });
  test('keeps unknown extensions accepted as binary files', () {
    expect(KingAiMediaFormatRegistry.categoryForName('mystery.unknownformat'),isNull);
    expect(KingAiFileVault.classify('mystery.unknownformat','application/octet-stream'),KingAiFileKind.binary);
  });
  test('recognizes archive, programming, document and specialist file families', () {
    expect(KingAiMediaFormatRegistry.categoryForName('backup.7z'), 'archive');
    expect(KingAiMediaFormatRegistry.categoryForName('source.tar.zst'), 'archive');
    expect(KingAiMediaFormatRegistry.categoryForName('package.apk'), 'archive');
    expect(KingAiMediaFormatRegistry.categoryForName('project.tsx'), 'code');
    expect(KingAiMediaFormatRegistry.categoryForName('engine.rs'), 'code');
    expect(KingAiMediaFormatRegistry.categoryForName('notebook.ipynb'), 'code');
    expect(KingAiMediaFormatRegistry.categoryForName('report.docx'), 'document');
    expect(KingAiMediaFormatRegistry.categoryForName('book.epub'), 'document');
    expect(KingAiMediaFormatRegistry.categoryForName('drawing.step'), 'engineering');
    expect(KingAiMediaFormatRegistry.categoryForName('dataset.parquet'), 'data');
    expect(KingAiMediaFormatRegistry.categoryForName('typeface.woff2'), 'font');
    expect(KingAiMediaFormatRegistry.categoryForName('program.exe'), 'executable');
  });
  test('vault maps archive, document, source and text categories', () {
    expect(KingAiFileVault.classify('backup.7z','application/octet-stream'),KingAiFileKind.archive);
    expect(KingAiFileVault.classify('report.docx','application/octet-stream'),KingAiFileKind.document);
    expect(KingAiFileVault.classify('engine.rs','application/octet-stream'),KingAiFileKind.code);
    expect(KingAiFileVault.classify('notes.jsonl','application/octet-stream'),KingAiFileKind.text);
  });
  test('normalizes Windows-style paths before recognizing the file name', () {\n    expect(KingAiMediaFormatRegistry.categoryForName(r'folder\\camera.CR3'), 'image');\n    expect(KingAiMediaFormatRegistry.categoryForName('folder/.gitignore'), 'text');\n  });\n  test('recognizes extensionless build files and common dotfiles', () {
    expect(KingAiMediaFormatRegistry.categoryForName('Dockerfile'), 'code');
    expect(KingAiMediaFormatRegistry.categoryForName('Makefile'), 'code');
    expect(KingAiMediaFormatRegistry.categoryForName('.gitignore'), 'text');
    expect(KingAiMediaFormatRegistry.categoryForName('.env'), 'text');
  });
  test('identifies content by signature when extension is missing or misleading', () {
    expect(
      KingAiFileVault.classify('unknown.bin','application/octet-stream',
        signature: [0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]),
      KingAiFileKind.image,
    );
    expect(
      KingAiFileVault.classify('notes.txt','text/plain',
        signature: [0x50,0x4b,0x03,0x04]),
      KingAiFileKind.archive,
    );
    expect(
      KingAiFileVault.classify('file.bin','application/octet-stream',
        signature: [0x25,0x50,0x44,0x46,0x2d]),
      KingAiFileKind.document,
    );
  });
  test('registry exposes a broad deterministic extension inventory', () {
    expect(KingAiMediaFormatRegistry.allExtensions.length,greaterThan(200));
  });

 });
}
