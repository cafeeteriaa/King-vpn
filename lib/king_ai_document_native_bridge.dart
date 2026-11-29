import 'dart:convert';
import 'dart:ffi';
import 'dart:io';

import 'package:ffi/ffi.dart';

typedef _ReadNative = Pointer<Utf8> Function(
  Pointer<Utf8>, Uint64, Uint64, Uint64, Uint64, Uint64,
);
typedef _ReadDart = Pointer<Utf8> Function(
  Pointer<Utf8>, int, int, int, int, int,
);
typedef _FreeNative = Void Function(Pointer<Utf8>);
typedef _FreeDart = void Function(Pointer<Utf8>);

/// Optional Android FFI bridge to the bounded Rust document parser.
///
/// A missing native library returns null so non-Android/test hosts and older
/// development builds retain the existing Dart reader. A parser rejection is
/// surfaced to the caller and is never silently retried through a weaker path.
class KingAiDocumentNativeBridge {
  KingAiDocumentNativeBridge._();

  static bool _loadAttempted = false;
  static _NativeBindings? _bindings;

  static _NativeBindings? _load() {
    if (_loadAttempted) return _bindings;
    _loadAttempted = true;
    if (!Platform.isAndroid) return null;
    try {
      final library = DynamicLibrary.open('libking_ai_document_engine.so');
      _bindings = _NativeBindings(
        library.lookupFunction<_ReadNative, _ReadDart>(
          'king_ai_document_read_json',
        ),
        library.lookupFunction<_FreeNative, _FreeDart>(
          'king_ai_document_string_free',
        ),
      );
    } on ArgumentError {
      _bindings = null;
    } on UnsupportedError {
      _bindings = null;
    }
    return _bindings;
  }

  static Future<Map<String, dynamic>?> readFile(
    File file, {
    required int maxInputBytes,
    required int maxEntries,
    required int maxEntryBytes,
    required int maxTotalDecodedBytes,
    required int maxCharacters,
  }) async {
    final bindings = _load();
    if (bindings == null) return null;

    final nativePath = file.path.toNativeUtf8(allocator: calloc);
    Pointer<Utf8> responsePointer = nullptr;
    try {
      responsePointer = bindings.read(
        nativePath,
        maxInputBytes,
        maxEntries,
        maxEntryBytes,
        maxTotalDecodedBytes,
        maxCharacters,
      );
      if (responsePointer == nullptr) {
        throw StateError('Rust document engine returned a null response.');
      }
      final response = jsonDecode(responsePointer.toDartString());
      if (response is! Map<String, dynamic>) {
        throw const FormatException('Rust document engine returned invalid JSON.');
      }
      if (response['ok'] != true) {
        final message = response['error']?.toString() ??
            'Rust document engine rejected the document.';
        switch (response['error_kind']) {
          case 'argument':
            throw ArgumentError(message);
          case 'state':
            throw StateError(message);
          default:
            throw FormatException(message);
        }
      }
      final document = response['document'];
      if (document is! Map) {
        throw const FormatException('Rust document engine omitted document data.');
      }
      return Map<String, dynamic>.from(document);
    } finally {
      if (responsePointer != nullptr) {
        bindings.free(responsePointer);
      }
      calloc.free(nativePath);
    }
  }
}

class _NativeBindings {
  const _NativeBindings(this.read, this.free);

  final _ReadDart read;
  final _FreeDart free;
}
