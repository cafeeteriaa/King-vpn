import 'package:flutter_test/flutter_test.dart';
import '../lib/king_ai_file_vault.dart';
import '../lib/king_ai_media_format_registry.dart';

void main() {
  group('KING AI universal media format registry', () {
    test('recognizes broad image, audio, video and subtitle extensions', () {
      expect(KingAiMediaFormatRegistry.categoryForName('camera.CR3'), 'image');
      expect(KingAiMediaFormatRegistry.categoryForName('artwork.psd'), 'image');
      expect(KingAiMediaFormatRegistry.categoryForName('track.dsf'), 'audio');
      expect(KingAiMediaFormatRegistry.categoryForName('voice.opus'), 'audio');
      expect(KingAiMediaFormatRegistry.categoryForName('movie.prores'), 'video');
      expect(KingAiMediaFormatRegistry.categoryForName('clip.m2ts'), 'video');
      expect(KingAiMediaFormatRegistry.categoryForName('captions.srt'), 'subtitle');
    });

    test('routes media classification before generic MIME fallback', () {
      expect(KingAiFileVault.classify('camera.cr3', 'application/octet-stream'), KingAiFileKind.image);
      expect(KingAiFileVault.classify('recording.opus', 'application/octet-stream'), KingAiFileKind.audio);
      expect(KingAiFileVault.classify('movie.prores', 'application/octet-stream'), KingAiFileKind.video);
    });

    test('keeps unknown extensions recognizable as unknown rather than rejecting them', () {
      expect(KingAiMediaFormatRegistry.categoryForName('mystery.unknownformat'), isNull);
      expect(KingAiFileVault.classify('mystery.unknownformat', 'application/octet-stream'), KingAiFileKind.binary);
    });

    test('registry exposes a broad deterministic extension inventory', () {
      expect(KingAiMediaFormatRegistry.allExtensions.length, greaterThan(200));
    });
  });
}
