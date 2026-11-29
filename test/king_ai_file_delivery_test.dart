import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

import '../lib/king_ai_file_delivery.dart';
import '../lib/king_ai_free_policy.dart';
import '../lib/king_ai_language_policy.dart';

void main() {
  group('KING AI file delivery', () {
    test('sanitizes downloaded filenames to a single safe leaf', () {
      expect(
        KingAiFileDelivery.sanitizeFileName('../../reports\\vpn.zip'),
        'vpn.zip',
      );
      expect(
        KingAiFileDelivery.sanitizeFileName('screen shot?.png'),
        'screen shot_.png',
      );
    });

    test('rejects empty and traversal-only filenames', () {
      expect(
        () => KingAiFileDelivery.sanitizeFileName('../../'),
        throwsFormatException,
      );
      expect(
        () => KingAiFileDelivery.sanitizeFileName(''),
        throwsFormatException,
      );
    });

    test('rejects private and local addresses returned by DNS', () {
      expect(
        isAllowedKingAiPublicAddress(InternetAddress.tryParse('8.8.8.8')!),
        isTrue,
      );
      expect(
        isAllowedKingAiPublicAddress(InternetAddress.tryParse('10.0.0.8')!),
        isFalse,
      );
      expect(
        isAllowedKingAiPublicAddress(InternetAddress.tryParse('127.0.0.1')!),
        isFalse,
      );
      expect(
        isAllowedKingAiPublicAddress(InternetAddress.tryParse('::1')!),
        isFalse,
      );
      expect(
        isAllowedKingAiPublicAddress(InternetAddress.tryParse('fd00::1')!),
        isFalse,
      );
      expect(
        isAllowedKingAiPublicAddress(InternetAddress.tryParse('fe80::1')!),
        isFalse,
      );
    });

    test('permits public HTTPS artifact URLs only', () {
      expect(
        isAllowedKingAiFreeRequest(
          Uri.parse('https://downloads.example.org/releases/tool.zip'),
          KingAiFreeNetworkPurpose.publicArtifactDownload,
        ),
        isTrue,
      );
      expect(
        isAllowedKingAiFreeRequest(
          Uri.parse('http://downloads.example.org/tool.zip'),
          KingAiFreeNetworkPurpose.publicArtifactDownload,
        ),
        isFalse,
      );
      expect(
        isAllowedKingAiFreeRequest(
          Uri.parse('https://127.0.0.1/private.zip'),
          KingAiFreeNetworkPurpose.publicArtifactDownload,
        ),
        isFalse,
      );
      expect(
        isAllowedKingAiFreeRequest(
          Uri.parse('https://localhost/private.zip'),
          KingAiFreeNetworkPurpose.publicArtifactDownload,
        ),
        isFalse,
      );
      expect(
        isAllowedKingAiFreeRequest(
          Uri.parse('https://api.openai.com/v1/files'),
          KingAiFreeNetworkPurpose.publicArtifactDownload,
        ),
        isFalse,
      );
    });
  });

  group('KING AI source language policy', () {
    test('recognizes plain text and log files as readable project sources', () {
      expect(
        KingAiLanguagePolicy.languageForPath('tools/README.txt'),
        KingAiSourceLanguage.plainText,
      );
      expect(
        KingAiLanguagePolicy.languageForPath('test/run.log'),
        KingAiSourceLanguage.plainText,
      );
      expect(
        KingAiLanguagePolicy.isSafeRepositoryPath('tools/README.txt'),
        isTrue,
      );
      expect(
        KingAiLanguagePolicy.isSafeRepositoryPath('docs/engineering/notes.md'),
        isTrue,
      );
      expect(
        KingAiLanguagePolicy.engineeringGuidance('tools/README.txt'),
        contains('Plain text/log'),
      );
    });
  });
}
