import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';
import 'errjournal.dart';
import 'dart:io';

// Replacement for the shared_preferences plugin. On this build the plugin's
// Android side throws NoSuchMethodError on every call, so the plugin is removed
// from the build and the app keeps its settings in one JSON file instead.
// The class keeps the same name and the same method signatures, so the rest of
// the code does not change.
//
// NOTE: The stored data is obfuscated (NOT encrypted) with a single-byte XOR mask
// before being written to disk. This only prevents casual reading; it is not security.
class SharedPreferences {
  SharedPreferences._(this._file, this._data);

  static const String _dirPath = '/data/data/com.kingvpn.king_vpn/files';
  static SharedPreferences? _inst;
  
  // SECURITY: single-byte XOR mask to prevent casual reading of plain UUIDs/Keys
  static const int _xorKey = 0x5A;

  /// Decode both the current XOR-obfuscated format and the legacy plain-JSON
  /// format. A corrupt or partially written file is never accepted as state.
  static Map<String, dynamic>? _decodeStoredMap(List<int> bytes) {
    if (bytes.isEmpty) return null;
    for (final candidate in <List<int>>[
      bytes.map((byte) => byte ^ _xorKey).toList(growable: false),
      bytes,
    ]) {
      try {
        final decoded = jsonDecode(utf8.decode(candidate));
        if (decoded is Map) return Map<String, dynamic>.from(decoded);
      } catch (_) {
        // Try the legacy representation before declaring the file invalid.
      }
    }
    return null;
  }

  /// Recover a fully flushed atomic-write staging file left behind if Android
  /// terminated the process between writing and renaming it into place.
  static void _recoverAtomicFile(File target) {
    final staged = File('${target.path}.tmp');
    if (!staged.existsSync()) return;
    try {
      final recovered = _decodeStoredMap(staged.readAsBytesSync());
      if (recovered == null) {
        staged.deleteSync();
        return;
      }
      staged.renameSync(target.path);
    } catch (error, stack) {
      errJournalAdd(error, kind: 'PREFS-ATOMIC-RECOVERY', st: stack);
    }
  }

  /// Test-only in-memory seed; production continues using the file-backed store.
  static void setMockInitialValues(Map<String, dynamic> values) {
    final path = '${Directory.systemTemp.path}/kingvpn-prefs-test-${DateTime.now().microsecondsSinceEpoch}.json';
    _inst = SharedPreferences._(File(path), Map<String, dynamic>.from(values));
  }


  final File _file;
  final Map<String, dynamic> _data;

  // فیکس ۲ (پرفورمنس): نوشتن روی دیسک debounce می‌شود (۲ ثانیه) و کلیدهای حجیم در
  // فایل‌های جانبی جدا نگه داشته می‌شوند؛ در حافظه همه‌چیز همان یک Map است.
  bool _dirty = false;
  Timer? _saveT;
  static const int _splitMinBytes = 256 * 1024;
  static const Map<String, List<String>> _sideFiles = {
    'prefs_cache.json': ['cache', 'list_cache'],
    'prefs_logs.json': ['dbgLines', 'dbgProbs3'],
    'prefs_nat.json': ['natvar2'],
  };
  final Map<String, String> _lastWritten = <String, String>{};

  static Future<SharedPreferences> getInstance() async {
    final cached = _inst;
    if (cached != null) return cached;
    File f;
    try {
      final dir = Directory(_dirPath);
      if (!dir.existsSync()) dir.createSync(recursive: true);
      f = File('$_dirPath/prefs.json');
    } catch (jex, jstk) { errJournalAdd(jex, st: jstk);
      f = File('${Directory.systemTemp.path}/prefs.json');
    }
    Map<String, dynamic> data = <String, dynamic>{};
    try {
      _recoverAtomicFile(f);
      if (f.existsSync()) {
        final decoded = _decodeStoredMap(f.readAsBytesSync());
        if (decoded != null) {
          data = decoded;
        } else if (f.lengthSync() > 0) {
          errJournalAdd(
            FormatException('Preferences file is not valid JSON'),
            kind: 'PREFS-LOAD-CORRUPT',
          );
        }
      }
    } catch (jex, jstk) {
      errJournalAdd(jex, kind: 'PREFS-LOAD', st: jstk);
    }
    // فیکس ۲: لود فایل‌های جانبی و merge در همان Map (جانبی‌ها بر کلید قدیمی در فایل اصلی غلبه دارند)
    bool needSplit = false;
    try {
      final dirPath = f.parent.path;
      for (final e in _sideFiles.entries) {
        final sf = File('$dirPath/${e.key}');
        _recoverAtomicFile(sf);
        if (!sf.existsSync()) continue;
        try {
          final m = _decodeStoredMap(sf.readAsBytesSync());
          if (m != null) {
            for (final k in e.value) {
              if (m.containsKey(k)) data[k] = m[k];
            }
          } else if (sf.lengthSync() > 0) {
            errJournalAdd(
              FormatException('Preferences sidecar ${e.key} is not valid JSON'),
              kind: 'PREFS-SIDECAR-CORRUPT',
            );
          }
        } catch (jex, jstk) {
          errJournalAdd(jex, kind: 'PREFS-SIDECAR-LOAD', st: jstk);
        }
      }
      // فایل اصلی بزرگ (>= 256KB) و هنوز تقسیم‌نشده: در اولین ذخیره‌ی debounce شده تقسیم می‌شود
      if (f.existsSync() && f.lengthSync() >= _splitMinBytes) needSplit = true;
    } catch (jex, jstk) { errJournalAdd(jex, st: jstk); }
    _inst = SharedPreferences._(f, data);
    if (needSplit) _inst!._save();
    return _inst!;
  }

  // فیکس ۲: همگام و ارزان؛ فقط علامت می‌گذارد و debounce را آماده می‌کند
  void _save() {
    _dirty = true;
    _saveSoon();
  }

  void _saveSoon() {
    _saveT ??= Timer(const Duration(seconds: 2), () {
      _saveT = null;
      if (!_dirty) return;
      _dirty = false;
      _writeAll();
    });
  }

  // منطق نوشتن (همان بدنه‌ی قبلی callback دیبانس) تا هم تایمر و هم flush() از آن استفاده کنند
  void _writeAll() {
    try {
      // کلیدها به چهار دسته تقسیم می‌شوند: فایل اصلی + سه فایل جانبی
      final Map<String, Map<String, dynamic>> parts = {
        for (final n in _sideFiles.keys) n: <String, dynamic>{},
      };
      final Map<String, dynamic> main = <String, dynamic>{};
      final Map<String, String> owner = {
        for (final e in _sideFiles.entries)
          for (final k in e.value) k: e.key,
      };
      _data.forEach((k, v) {
        final o = owner[k];
        if (o == null) {
          main[k] = v;
        } else {
          parts[o]![k] = v;
        }
      });
      final dirPath = _file.parent.path;
      final Map<String, Map<String, dynamic>> jobs = {
        _file.path: main,
        for (final e in parts.entries) '$dirPath/${e.key}': e.value,
      };
      jobs.forEach((path, map) {
        try {
          final jsonString = jsonEncode(map);
          // فایل جانبی بدون تغییر (و خالی) دوباره نوشته نمی‌شود
          if (_lastWritten[path] == jsonString) return;
          final rawBytes = utf8.encode(jsonString);
          // SECURITY: Encode XOR mask before writing to disk
          final enc = Uint8List(rawBytes.length);
          for (var i = 0; i < rawBytes.length; i++) {
            enc[i] = rawBytes[i] ^ _xorKey;
          }
          // اتمیک: اول فایل موقت با flush، بعد rename (فایل اصلی هیچ‌وقت نیمه‌نوشته نمی‌ماند)
          final tmp = File('$path.tmp');
          tmp.writeAsBytesSync(enc, flush: true);
          tmp.renameSync(path);
          _lastWritten[path] = jsonString;
        } catch (jex, jstk) { errJournalAdd(jex, st: jstk); }
      });
    } catch (jex, jstk) { errJournalAdd(jex, st: jstk);}
  }

  // همگام‌سازی فوری روی دیسک (مثلاً هنگام paused/detached) تا ۲ ثانیه‌ی debounce داده از دست ندهد.
  // همان منطق debounce را (شامل فایل‌های جانبی، XOR و rename اتمیک) صدا می‌زند.
  Future<void> flush() async {
    _saveT?.cancel();
    _saveT = null;
    if (!_dirty) return;
    _dirty = false;
    try {
      _writeAll();
    } catch (e) {
      errJournalAdd(e, kind: 'SILENT-FILE');
    }
  }

  /// Flushes pending writes and verifies the requested key by reading the
  /// atomically replaced, XOR-obfuscated file back from disk.
  Future<bool> flushVerified(String key) async {
    _saveT?.cancel();
    _saveT = null;
    _dirty = false;
    _writeAll();
    try {
      final side = _sideFiles.entries.where((entry) => entry.value.contains(key));
      final target = side.isEmpty
          ? _file
          : File('${_file.parent.path}/${side.first.key}');
      if (!target.existsSync()) return false;
      final bytes = target.readAsBytesSync();
      if (bytes.isEmpty) return false;
      final decoded = jsonDecode(
        utf8.decode(bytes.map((byte) => byte ^ _xorKey).toList()),
      );
      if (decoded is! Map || !decoded.containsKey(key)) return false;
      return jsonEncode(decoded[key]) == jsonEncode(_data[key]);
    } catch (error, stack) {
      errJournalAdd(error, kind: 'PREFS-FLUSH-VERIFY', st: stack);
      return false;
    }
  }

  bool containsKey(String key) => _data.containsKey(key);

  Set<String> getKeys() => _data.keys.toSet();

  Object? get(String key) => _data[key];

  bool? getBool(String key) {
    final v = _data[key];
    return v is bool ? v : null;
  }

  int? getInt(String key) {
    final v = _data[key];
    if (v is int) return v;
    if (v is num) return v.toInt();
    return null;
  }

  double? getDouble(String key) {
    final v = _data[key];
    return v is num ? v.toDouble() : null;
  }

  String? getString(String key) {
    final v = _data[key];
    return v is String ? v : null;
  }

  List<String>? getStringList(String key) {
    final v = _data[key];
    if (v is List) return v.map((e) => e.toString()).toList();
    return null;
  }

  Future<bool> setBool(String key, bool value) async {
    _data[key] = value;
    _save();
    return true;
  }

  Future<bool> setInt(String key, int value) async {
    _data[key] = value;
    _save();
    return true;
  }

  Future<bool> setDouble(String key, double value) async {
    _data[key] = value;
    _save();
    return true;
  }

  Future<bool> setString(String key, String value) async {
    _data[key] = value;
    _save();
    return true;
  }

  Future<bool> setStringList(String key, List<String> value) async {
    _data[key] = List<String>.from(value);
    _save();
    return true;
  }

  Future<bool> remove(String key) async {
    _data.remove(key);
    _save();
    return true;
  }
}
