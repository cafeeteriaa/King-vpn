# KING AI polyglot CI validation (Revision 73)

The Android CI already performs the executable checks for the languages that
currently make up the app: Python source guards/bytecode compilation, Dart
unit tests and analysis, and Android Gradle compilation (including the native
Java/Kotlin sources copied by `prepare_android.py`).

After those steps succeed, `tools/validate_polyglot_ci.py` inventories source
languages and requires their corresponding evidence artifacts. A language
with no source files is explicitly reported as SKIPPED. If a new language
appears without a configured validator, CI fails closed as BLOCKED rather
than treating its presence as success.

This gate is deliberately conservative: the report records evidence-file
presence after successful preceding workflow steps. It does not claim
independent compiler coverage for every source file, production signing,
device validation, or deployment. Rust, Go, C/C++, and JavaScript/TypeScript
must receive dedicated toolchain jobs when their source is introduced.
