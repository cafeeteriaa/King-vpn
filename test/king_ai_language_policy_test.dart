import 'package:flutter_test/flutter_test.dart';
import '../lib/king_ai_language_policy.dart';

void main() {
  group('KING AI language selection', () {
    test('selects the native implementation language from repository paths', () {
      expect(KingAiLanguagePolicy.languageForPath('lib/main.dart'), KingAiSourceLanguage.dart);
      expect(KingAiLanguagePolicy.languageForPath('android_src/MainActivity.kt'), KingAiSourceLanguage.kotlin);
      expect(KingAiLanguagePolicy.languageForPath('android_src/LegacyBridge.java'), KingAiSourceLanguage.java);
      expect(KingAiLanguagePolicy.languageForPath('rust/src/lib.rs'), KingAiSourceLanguage.rust);
      expect(KingAiLanguagePolicy.languageForPath('cpp/src/tunnel.cpp'), KingAiSourceLanguage.cpp);
      expect(KingAiLanguagePolicy.languageForPath('go/singbox/main.go'), KingAiSourceLanguage.go);
      expect(KingAiLanguagePolicy.languageForPath('go.mod'), KingAiSourceLanguage.goModule);
      expect(KingAiLanguagePolicy.languageForPath('android/app/build.gradle.kts'), KingAiSourceLanguage.gradleKotlin);
      expect(KingAiLanguagePolicy.languageForPath('.github/workflows/build.yml'), KingAiSourceLanguage.yaml);
    });

    test('accepts supported source trees and rejects traversal or secret material', () {
      for (final path in [
        'lib/feature.dart', 'test/feature_test.dart', 'android/app/src/main/java/App.java',
        'android_src/MainActivity.kt', 'rust/src/lib.rs', 'cpp/src/tunnel.cpp',
        'jni/bridge.cpp', '.github/workflows/build.yml', 'tools/check.py',
        'CMakeLists.txt', 'Cargo.toml', 'settings.gradle.kts',
        'go/singbox/main.go', 'go.mod', 'go.sum',
      ]) {
        expect(KingAiLanguagePolicy.isSafeRepositoryPath(path), isTrue, reason: path);
      }
      for (final path in [
        '../secrets.txt', '/etc/passwd', 'lib/../../secret.dart',
        'android/local.properties', 'keys/release.jks', 'lib/private.pem',
        '.git/config', 'build/output.dart', 'unknown/file.bin',
      ]) {
        expect(KingAiLanguagePolicy.isSafeRepositoryPath(path), isFalse, reason: path);
      }
    });

    test('marks platform, native, build and CI changes for privileged review', () {
      for (final path in [
        'android_src/MainActivity.kt', 'rust/src/lib.rs', 'cpp/src/tunnel.cpp',
        'android/app/build.gradle', '.github/workflows/build.yml', 'CMakeLists.txt',
      ]) {
        expect(KingAiLanguagePolicy.requiresPrivilegedReview(path), isTrue, reason: path);
      }
      expect(KingAiLanguagePolicy.requiresPrivilegedReview('lib/network.dart'), isFalse);
    });

    test('marks dependency and build manifests for privileged review', () {
      for (final path in [
        'package.json', 'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml',
        'requirements.txt', 'pyproject.toml', 'Makefile', 'Cargo.toml',
        'Cargo.lock', 'go.mod', 'go.sum', 'go.work', 'go.work.sum',
        'tsconfig.json',
      ]) {
        expect(KingAiLanguagePolicy.requiresPrivilegedReview(path), isTrue, reason: path);
      }
      expect(
        KingAiLanguagePolicy.engineeringGuidance('package.json'),
        contains('lifecycle scripts'),
      );
      expect(
        KingAiLanguagePolicy.engineeringGuidance('requirements.txt'),
        contains('isolated environment'),
      );
    });

    test('provides a concrete validator profile for each implementation language', () {
      expect(KingAiLanguagePolicy.engineeringGuidance('rust/src/lib.rs'), contains('cargo test'));
      expect(KingAiLanguagePolicy.engineeringGuidance('cpp/src/tunnel.cpp'), contains('NDK'));
      expect(KingAiLanguagePolicy.engineeringGuidance('go/singbox/main.go'), contains('go test'));
      expect(KingAiLanguagePolicy.engineeringGuidance('android_src/MainActivity.kt'), contains('Gradle'));
      expect(KingAiLanguagePolicy.engineeringGuidance('lib/main.dart'), contains('dart format'));
    });
  });
}
