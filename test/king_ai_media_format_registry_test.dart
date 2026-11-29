import 'package:flutter_test/flutter_test.dart';

import '../lib/king_ai_media_format_registry.dart';

void main() {
  group('KING AI media format registry', () {
    test('recognizes case-insensitive extensions and full paths', () {
      expect(KingAiMediaFormatRegistry.categoryForName('/tmp/PHOTO.JpEg'), 'image');
      expect(KingAiMediaFormatRegistry.categoryForName(r'C:\\media\\clip.MP4'), 'video');
      expect(KingAiMediaFormatRegistry.categoryForName('voice.OPUS'), 'audio');
      expect(KingAiMediaFormatRegistry.categoryForName('backup.7Z'), 'archive');
      expect(KingAiMediaFormatRegistry.categoryForName('manual.PDF'), 'document');
    });

    test('recognizes extensionless names and dotfiles', () {
      expect(KingAiMediaFormatRegistry.categoryForName('Dockerfile'), 'code');
      expect(KingAiMediaFormatRegistry.categoryForName('Makefile'), 'code');
      expect(KingAiMediaFormatRegistry.categoryForName('meson.build'), 'code');
      expect(KingAiMediaFormatRegistry.categoryForName('.gitignore'), 'text');
      expect(KingAiMediaFormatRegistry.categoryForName('.env.example'), 'text');
    });

    test('uses the longest compound suffix before a simple suffix', () {
      expect(KingAiMediaFormatRegistry.extensionForName('scan.nii.gz'), 'nii.gz');
      expect(KingAiMediaFormatRegistry.categoryForName('scan.nii.gz'), 'engineering');
      expect(KingAiMediaFormatRegistry.categoryForName('source.d.ts'), 'code');
      expect(KingAiMediaFormatRegistry.categoryForName('app.gradle.kts'), 'code');
      expect(KingAiMediaFormatRegistry.categoryForName('backup.tar.gz'), 'archive');
    });

    test('does not confuse path length with basename extension position', () {
      expect(KingAiMediaFormatRegistry.categoryForName('/a/very/long/path/readme.md'), 'document');
      expect(KingAiMediaFormatRegistry.categoryForName('x/a.dart'), 'code');
      expect(KingAiMediaFormatRegistry.categoryForName('unknown'), isNull);
      expect(KingAiMediaFormatRegistry.categoryForName('file.'), isNull);
    });

    test('recognizes common binary signatures independently of extension', () {
      expect(KingAiMediaFormatRegistry.categoryForSignature([0x25,0x50,0x44,0x46,0x2d]), 'document');
      expect(KingAiMediaFormatRegistry.categoryForSignature([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]), 'image');
      expect(KingAiMediaFormatRegistry.categoryForSignature([0x52,0x49,0x46,0x46,0,0,0,0,0x41,0x56,0x49,0x20]), 'video');
      expect(KingAiMediaFormatRegistry.categoryForSignature([0x66,0x4c,0x61,0x43]), 'audio');
      expect(KingAiMediaFormatRegistry.categoryForSignature([0x7f,0x45,0x4c,0x46]), 'executable');
      expect(KingAiMediaFormatRegistry.categoryForSignature([1,2,3,4]), isNull);
    });

    test('exposes an immutable-by-convention union without duplicates', () {
      final all = KingAiMediaFormatRegistry.allExtensions;
      expect(all.contains('pdf'), isTrue);
      expect(all.contains('mp4'), isTrue);
      expect(all.contains('nii.gz'), isTrue);
      expect(all.length, greaterThan(200));
    });
  });
}
