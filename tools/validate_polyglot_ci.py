#!/usr/bin/env python3
"""Fail-closed inventory and evidence gate for source languages in KING VPN CI.

This does not pretend an absent toolchain passed. It verifies that each language
actually present in the repository has a corresponding successful CI evidence
artifact produced by the existing build/test steps.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED = {".git", ".dart_tool", ".gradle", "build", "build_app", "__pycache__", ".venv", "venv"}
SOURCE_SUFFIXES = {
    "Python": {".py"},
    "Dart": {".dart"},
    "Kotlin": {".kt", ".kts"},
    "Java": {".java"},
    "C/C++": {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"},
    "Go": {".go"},
    "Rust": {".rs"},
    "JavaScript/TypeScript": {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"},
}


def source_files() -> list[Path]:
    found = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or any(part in EXCLUDED for part in path.parts):
            continue
        if path.suffix.lower() in set().union(*SOURCE_SUFFIXES.values()):
            found.append(path)
    return found


def main() -> int:
    files = source_files()
    present = {
        language: [p for p in files if p.suffix.lower() in suffixes]
        for language, suffixes in SOURCE_SUFFIXES.items()
    }
    present = {name: paths for name, paths in present.items() if paths}
    build = ROOT / "build_app"
    evidence = {
        "Python": [ROOT / "source-guard.log"],
        "Dart": [build / "test.log", build / "analyze.log"],
        "Kotlin": [build / "build" / "app" / "outputs" / "flutter-apk" / "app-arm64-v8a-release.apk"],
        "Java": [build / "build" / "app" / "outputs" / "flutter-apk" / "app-arm64-v8a-release.apk"],
        "C/C++": [build / "build" / "app" / "outputs" / "flutter-apk" / "app-arm64-v8a-release.apk"],
    }
    results = []
    failures = []
    for language, paths in sorted(present.items()):
        required = evidence.get(language)
        if required is None:
            results.append({"language": language, "status": "BLOCKED", "reason": "Source exists but no language-specific CI validator is configured"})
            failures.append(language)
            continue
        missing = [str(p.relative_to(ROOT)) for p in required if not p.is_file() or p.stat().st_size == 0]
        if missing:
            results.append({"language": language, "status": "FAIL", "reason": "Missing successful-step evidence: " + ", ".join(missing)})
            failures.append(language)
        else:
            results.append({"language": language, "status": "EVIDENCE_PRESENT", "evidence": [str(p.relative_to(ROOT)) for p in required]})

    absent = sorted(set(SOURCE_SUFFIXES) - set(present))
    report = {
        "schema": 1,
        "scope": "repository source files excluding generated/build/vendor directories",
        "languages": results,
        "not_present": [{"language": name, "status": "SKIPPED", "reason": "No matching source files detected"} for name in absent],
        "note": "EVIDENCE_PRESENT confirms required CI artifacts exist; it is not a substitute for reading individual compiler/test results or physical-device validation.",
    }
    output = ROOT / "polyglot-validation-report.json"
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    if failures:
        print("Polyglot validation blocked/failed for: " + ", ".join(failures), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
