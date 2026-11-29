/// Repository-aware language selection and safe source-path policy for KING AI.
enum KingAiSourceLanguage {
  dart, kotlin, java, rust, cpp, go, goModule, python, javascript, typescript,
  gradleKotlin, gradleGroovy, cmake, yaml, shell, xml, toml, json,
  markdown, plainText, properties, unknown,
}

class KingAiLanguagePolicy {
  static const Set<String> _roots = {
    'lib', 'test', 'tools', 'scripts', 'android', 'android_src',
    'jni', 'native', 'rust', 'cpp', 'go', 'src', '.github', 'docs',
  };

  static const Set<String> _rootFiles = {
    'pubspec.yaml', 'analysis_options.yaml', 'cargo.toml', 'cargo.lock',
    'cmakelists.txt', 'settings.gradle', 'settings.gradle.kts',
    'build.gradle', 'build.gradle.kts', 'gradle.properties',
    'prepare_android.py', 'pyproject.toml', 'makefile', 'go.mod', 'go.sum',
    'go.work', 'go.work.sum', 'package.json', 'package-lock.json',
    'tsconfig.json', 'requirements.txt', 'yarn.lock', 'pnpm-lock.yaml', 'readme.txt',
  };

  static KingAiSourceLanguage languageForPath(String path) {
    final lower = path.toLowerCase();
    final name = lower.split('/').last;
    if (name.endsWith('.dart')) return KingAiSourceLanguage.dart;
    if (name.endsWith('.kt') || name.endsWith('.kts')) {
      return name.endsWith('.kts') && lower.contains('gradle')
          ? KingAiSourceLanguage.gradleKotlin
          : KingAiSourceLanguage.kotlin;
    }
    if (name.endsWith('.java')) return KingAiSourceLanguage.java;
    if (name.endsWith('.rs')) return KingAiSourceLanguage.rust;
    if (name.endsWith('.go')) return KingAiSourceLanguage.go;
    if (name == 'go.mod' || name == 'go.sum' || name == 'go.work' || name == 'go.work.sum') return KingAiSourceLanguage.goModule;
    if (name.endsWith('.c') || name.endsWith('.cc') ||
        name.endsWith('.cpp') || name.endsWith('.cxx') ||
        name.endsWith('.h') || name.endsWith('.hh') ||
        name.endsWith('.hpp') || name.endsWith('.hxx')) {
      return KingAiSourceLanguage.cpp;
    }
    if (name.endsWith('.py')) return KingAiSourceLanguage.python;
    if (name.endsWith('.ts') || name.endsWith('.tsx')) {
      return KingAiSourceLanguage.typescript;
    }
    if (name.endsWith('.js') || name.endsWith('.jsx') ||
        name.endsWith('.mjs') || name.endsWith('.cjs')) {
      return KingAiSourceLanguage.javascript;
    }
    if (name == 'cmakelists.txt' || name.endsWith('.cmake')) {
      return KingAiSourceLanguage.cmake;
    }
    if (name.endsWith('.gradle')) return KingAiSourceLanguage.gradleGroovy;
    if (name.endsWith('.yaml') || name.endsWith('.yml')) {
      return KingAiSourceLanguage.yaml;
    }
    if (name.endsWith('.sh') || name.endsWith('.bash')) {
      return KingAiSourceLanguage.shell;
    }
    if (name.endsWith('.xml')) return KingAiSourceLanguage.xml;
    if (name.endsWith('.toml')) return KingAiSourceLanguage.toml;
    if (name.endsWith('.json')) return KingAiSourceLanguage.json;
    if (name.endsWith('.md')) return KingAiSourceLanguage.markdown;\n    if (name.endsWith('.txt') || name.endsWith('.log')) return KingAiSourceLanguage.plainText;
    if (name.endsWith('.properties')) return KingAiSourceLanguage.properties;
    return KingAiSourceLanguage.unknown;
  }

  static bool isSafeRepositoryPath(String path) {
    if (path.isEmpty || path.length > 512 || path.startsWith('/') ||
        path.contains('\\') || path.contains('\u0000') ||
        path.split('/').any((part) => part.isEmpty || part == '.' || part == '..')) {
      return false;
    }
    final lower = path.toLowerCase();
    final name = lower.split('/').last;
    if (lower.startsWith('.git/') || lower.contains('/.git/') ||
        lower.startsWith('build/') || lower.contains('/build/') ||
        lower.startsWith('.dart_tool/') || lower.contains('/.dart_tool/') ||
        lower.startsWith('.gradle/') || lower.contains('/.gradle/') ||
        lower == 'local.properties' || name == 'local.properties' ||
        name.endsWith('.jks') || name.endsWith('.keystore') ||
        name.endsWith('.p12') || name.endsWith('.pfx') ||
        name.endsWith('.pem') || name.endsWith('.key') ||
        name == 'gradle-wrapper.jar') {
      return false;
    }
    final parts = path.split('/');
    if (parts.length == 1) return _rootFiles.contains(name);
    if (!_roots.contains(parts.first)) return false;
    if (parts.first == '.github' &&
        (parts.length < 3 || parts[1] != 'workflows')) return false;
    return languageForPath(path) != KingAiSourceLanguage.unknown;
  }

  static bool requiresPrivilegedReview(String path) {
    final normalized = path.toLowerCase();
    final language = languageForPath(path);
    const dependencyAndBuildManifests = {
      'package.json',
      'package-lock.json',
      'yarn.lock',
      'pnpm-lock.yaml',
      'requirements.txt',
      'pyproject.toml',
      'makefile',
      'cargo.toml',
      'cargo.lock',
      'go.mod',
      'go.sum',
      'go.work',
      'go.work.sum',
      'tsconfig.json',
    };
    return dependencyAndBuildManifests.contains(normalized) ||
        path == 'lib/king_local_ai.dart' ||
        path == 'lib/main.dart' ||
        path == 'lib/king_ai_background.dart' ||
        path.startsWith('lib/auto_scanners') ||
        path.startsWith('lib/nat_ultra') ||
        path.startsWith('lib/national_engine') ||
        path.startsWith('lib/network_health') ||
        path.startsWith('lib/nnie_core') ||
        path.startsWith('lib/iran_ai_extras') ||
        path.startsWith('android/') ||
        path.startsWith('android_src/') ||
        path.startsWith('jni/') ||
        path.startsWith('native/') ||
        path.startsWith('rust/') ||
        path.startsWith('cpp/') ||
        path.startsWith('go/') ||
        language == KingAiSourceLanguage.go ||
        language == KingAiSourceLanguage.goModule ||
        path.startsWith('.github/workflows/') ||
        language == KingAiSourceLanguage.gradleKotlin ||
        language == KingAiSourceLanguage.gradleGroovy ||
        language == KingAiSourceLanguage.cmake ||
        language == KingAiSourceLanguage.yaml ||
        language == KingAiSourceLanguage.toml ||
        language == KingAiSourceLanguage.xml ||
        language == KingAiSourceLanguage.properties;
  }

  static String engineeringGuidance(String path) {
    final normalized = path.toLowerCase();
    if (normalized == 'package.json' ||
        normalized == 'package-lock.json' ||
        normalized == 'yarn.lock' ||
        normalized == 'pnpm-lock.yaml') {
      return 'JavaScript dependency manifest: review package provenance, lifecycle scripts, transitive dependency changes and lockfile consistency; run npm ci and the repository test suite.';
    }
    if (normalized == 'requirements.txt' || normalized == 'pyproject.toml') {
      return 'Python dependency manifest: review package provenance, version constraints and transitive dependencies; run pip check and the repository test suite in an isolated environment.';
    }
    if (normalized == 'makefile') {
      return 'Build orchestration: review every executed command, environment variable and output path; run the affected deterministic build targets in CI.';
    }
    if (normalized == 'cargo.toml' || normalized == 'cargo.lock') {
      return 'Rust dependency manifest: review crate provenance, features, build scripts and lockfile consistency; run cargo check and cargo test.';
    }
    if (normalized == 'go.mod' || normalized == 'go.sum' ||
        normalized == 'go.work' || normalized == 'go.work.sum') {
      return 'Go dependency manifest: review module origins and version changes; run go mod verify, go vet and go test.';
    }
    if (normalized == 'tsconfig.json') {
      return 'TypeScript compiler configuration: review module resolution, strictness, target and path aliases; run the project type checker and tests.';
    }
    switch (languageForPath(path)) {
      case KingAiSourceLanguage.dart:
        return 'Dart/Flutter: preserve widget, async, isolate and plugin contracts; run dart format, analyze and Flutter tests.';
      case KingAiSourceLanguage.kotlin:
        return 'Kotlin/Android: preserve lifecycle, permissions, service and coroutine contracts; run Gradle Kotlin compilation and Android tests.';
      case KingAiSourceLanguage.java:
        return 'Java/Android: preserve SDK and plugin compatibility; compile the Android module and run relevant tests.';
      case KingAiSourceLanguage.rust:
        return 'Rust: preserve FFI safety and ownership; run cargo fmt, cargo check, cargo test and clippy for the target ABI.';
      case KingAiSourceLanguage.cpp:
        return 'C/C++: preserve JNI/NDK ABI and memory ownership; run CMake/NDK compilation, native tests and ABI packaging checks.';
      case KingAiSourceLanguage.go:
        return 'Go: preserve module and platform build tags; run gofmt, go vet and go test, plus Android cross-compilation or gomobile checks where required.';
      case KingAiSourceLanguage.goModule:
        return 'Go module manifest: review version compatibility and transitive dependencies; run go mod tidy and go mod verify, then go test.';
      case KingAiSourceLanguage.python:
        return 'Python tooling: run syntax/format checks and the exact unittest or pytest suite.';
      case KingAiSourceLanguage.gradleKotlin:
      case KingAiSourceLanguage.gradleGroovy:
        return 'Gradle: inspect dependency and task graph effects; run the affected Gradle configuration, compile and packaging tasks.';
      case KingAiSourceLanguage.cmake:
        return 'CMake: validate toolchain, ABI, flags and native target graph; configure and build each required Android ABI.';
      case KingAiSourceLanguage.yaml:
        return 'YAML/CI: validate syntax, permissions, triggers, secrets exposure and workflow behavior; run workflow-specific checks.';
      case KingAiSourceLanguage.shell:
        return 'Shell: validate quoting, error handling and portability; run shellcheck when available and deterministic tests.';
      case KingAiSourceLanguage.typescript:
      case KingAiSourceLanguage.javascript:
        return 'JavaScript/TypeScript: preserve runtime and package contracts; run formatter, type checker, lint and tests.';
      case KingAiSourceLanguage.xml:
      case KingAiSourceLanguage.toml:
      case KingAiSourceLanguage.json:
      case KingAiSourceLanguage.markdown:
        return 'Markdown documentation: preserve links, code fences, headings and referenced paths; check rendered structure.';
      case KingAiSourceLanguage.plainText:
        return 'Plain text/log: preserve encoding and line endings; inspect timestamps and redact credentials before sharing.';
      case KingAiSourceLanguage.properties:
        return 'Properties/configuration file: validate schema and consumers; do not infer correctness from syntax alone.';
      case KingAiSourceLanguage.unknown:
        return 'Unknown language: do not modify until the required language and validator are identified.';
    }
  }
}
