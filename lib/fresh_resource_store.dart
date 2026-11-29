import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:path_provider/path_provider.dart';

/// Persistent app-private cache for public VPN profiles.
/// Reads and merges are streamed so the four-million-entry ceiling does not
/// imply a four-million-object in-memory list.
class FreshResourceStore {
  FreshResourceStore._();

  static const int maxEntries = 4_000_000;
  static const int maxStorageBytes = 500 * 1024 * 1024;
  static const int defaultPageSize = 300;
  static const int maxPageSize = 10000;
  static const int maxMetadataBytes = 64 * 1024;
  static const String directoryName = 'KingVPN/ResourcesFresh';
  static const String _configFileName = 'configs.txt';
  static const String _metadataFileName = 'metadata.json';

  static Future<Directory> directory() async {
    final root = await getApplicationSupportDirectory();
    final dir = Directory('${root.path}/$directoryName');
    if (!await dir.exists()) await dir.create(recursive: true);
    return dir;
  }

  static Future<File> _configFile() async =>
      File('${(await directory()).path}/$_configFileName');

  static Future<String> get storagePath async => (await directory()).path;

  static String? normalizeLink(String value) {
    final link = value.trim();
    if (link.isEmpty || link.length > 65536) return null;
    // A profile is exactly one line. Never strip embedded CR/LF/control bytes:
    // doing so could concatenate attacker-controlled records into one URI.
    if (link.contains(' ') ||
        link.codeUnits.any((unit) => unit < 0x20 || unit == 0x7f)) {
      return null;
    }
    final lower = link.toLowerCase();
    if (!(lower.startsWith('vless://') ||
        lower.startsWith('vmess://') ||
        lower.startsWith('trojan://') ||
        lower.startsWith('ss://') ||
        lower.startsWith('hysteria2://') ||
        lower.startsWith('hy2://') ||
        lower.startsWith('tuic://'))) {
      return null;
    }
    return link;
  }

  /// Produces a comparison key without rewriting the saved profile.
  /// URI schemes and DNS/IPv6 host names are case-insensitive; user IDs,
  /// passwords, base64 payloads, paths, query values and ports stay intact.
  static String _deduplicationKey(String link) {
    final schemeEnd = link.indexOf('://');
    if (schemeEnd <= 0) return link;
    final scheme = link.substring(0, schemeEnd).toLowerCase();
    final remainder = link.substring(schemeEnd + 3);

    // VMess payloads and legacy Shadowsocks links may be opaque base64.
    // Without an explicit user-info/host separator, never lowercase payload.
    final authorityEnd = remainder.indexWhere(
      (character) => character == '/' || character == '?' || character == '#',
    );
    final authorityLength =
        authorityEnd < 0 ? remainder.length : authorityEnd;
    final authority = remainder.substring(0, authorityLength);
    final at = authority.lastIndexOf('@');
    if (at < 0) return scheme + '://' + remainder;

    final userInfo = authority.substring(0, at + 1);
    final hostPort = authority.substring(at + 1);
    if (hostPort.isEmpty) {
      return scheme + '://' + authority + remainder.substring(authorityLength);
    }

    var normalizedHostPort = hostPort;
    if (hostPort.startsWith('[')) {
      final close = hostPort.indexOf(']');
      if (close > 0) {
        normalizedHostPort =
            hostPort.substring(0, close + 1).toLowerCase() +
            hostPort.substring(close + 1);
      }
    } else {
      final colon = hostPort.lastIndexOf(':');
      final hasNumericPort = colon > 0 &&
          RegExp(r'^[0-9]+$').hasMatch(hostPort.substring(colon + 1));
      final host = hasNumericPort
          ? hostPort.substring(0, colon)
          : hostPort;
      final suffix = hasNumericPort ? hostPort.substring(colon) : '';
      normalizedHostPort = host.toLowerCase() + suffix;
    }

    final normalizedAuthority = userInfo + normalizedHostPort;
    return scheme + '://' + normalizedAuthority +
        remainder.substring(authorityLength);
  }

  static List<String> normalizeLinks(Iterable<String> values) {
    final seen = <String>{};
    final result = <String>[];
    var bytes = 0;
    for (final value in values) {
      final link = normalizeLink(value);
      if (link == null || !seen.add(_deduplicationKey(link))) continue;
      final size = utf8.encode(link).length + 1;
      if (result.length >= maxEntries || bytes + size > maxStorageBytes) break;
      result.add(link);
      bytes += size;
    }
    return result;
  }

  /// Opens a sequential cursor. Keep it between page reads to avoid rescanning
  /// the start of the file for each batch.
  static Future<int> get storageBytes async {
    final file = await _configFile();
    return await file.exists() ? file.length() : 0;
  }

  static Future<FreshResourceCursor?> openCursor({int? startAtByte}) async {
    final file = await _configFile();
    if (!await file.exists()) return null;
    final length = await file.length();
    var offset = startAtByte;
    if (offset == null) {
      final saved = (await metadata())['cursorBytes'];
      offset = saved is num ? saved.toInt() : 0;
    }
    if (offset < 0 || offset >= length) offset = 0;
    // Arbitrary offsets must be aligned to a line boundary. Saved cursors are
    // already aligned, while external callers may supply any byte position.
    if (offset > 0) {
      final handle = await file.open();
      try {
        await handle.setPosition(offset - 1);
        final previous = await handle.readByte();
        if (previous != 10) {
          while (await handle.position() < length) {
            if (await handle.readByte() == 10) break;
          }
        }
        offset = await handle.position();
      } finally {
        await handle.close();
      }
    }
    final stream = file.openRead(offset).transform(utf8.decoder).transform(const LineSplitter());
    return FreshResourceCursor(StreamIterator<String>(stream), byteOffset: offset);
  }

  static Future<void> saveCursor(int byteOffset) async {
    final config = await _configFile();
    final length = await config.exists() ? await config.length() : 0;
    final safeOffset = byteOffset.clamp(0, length).toInt();
    final data = await metadata();
    data['cursorBytes'] = safeOffset;
    await _writeMetadataMap(data);
  }

  /// Compatibility API for small consumers. Production offline scanning uses
  /// openCursor() and bounded pages instead.
  static Future<List<String>> readLinks() async {
    final cursor = await openCursor(startAtByte: 0);
    if (cursor == null) return <String>[];
    final values = <String>[];
    try {
      while (!cursor.isDone) {
        values.addAll(await cursor.nextPage());
      }
    } finally {
      await cursor.close();
    }
    return values;
  }

  static Future<int> saveSnapshot(
    Iterable<String> links, {
    String source = 'online',
  }) async {
    final file = await _configFile();
    final temp = File('${file.path}.tmp');
    final sink = temp.openWrite();
    final seen = <String>{};
    var count = 0;
    var bytes = 0;
    var closed = false;
    try {
      for (final raw in links) {
        final link = normalizeLink(raw);
        if (link == null || !seen.add(_deduplicationKey(link))) continue;
        final size = utf8.encode(link).length + 1;
        if (count >= maxEntries || bytes + size > maxStorageBytes) break;
        sink.writeln(link);
        count++;
        bytes += size;
      }
      await sink.flush();
      await sink.close();
      closed = true;
      await temp.rename(file.path);
      await _writeMetadata(source: source, count: count, bytes: bytes, cursorBytes: 0);
      return count;
    } catch (_) {
      if (!closed) await sink.close();
      if (await temp.exists()) await temp.delete();
      rethrow;
    }
  }

  /// Streaming merge: RAM use scales with the incoming batch, not the
  /// existing offline file. Existing entries win on normalized URI identity;
  /// only scheme/host casing is normalized for comparison, never credentials.
  static Future<int> merge(
    Iterable<String> links, {
    String source = 'online',
  }) async {
    final incoming = <String, String>{};
    for (final raw in links) {
      final link = normalizeLink(raw);
      if (link != null) {
        incoming.putIfAbsent(_deduplicationKey(link), () => link);
      }
    }

    final file = await _configFile();
    final temp = File('${file.path}.tmp');
    final sink = temp.openWrite();
    var count = 0;
    var bytes = 0;

    void writeLink(String link) {
      sink.writeln(link);
      count++;
      bytes += utf8.encode(link).length + 1;
    }

    try {
      if (await file.exists()) {
        final existingSeen = <String>{};
        await for (final raw in file.openRead().transform(utf8.decoder).transform(const LineSplitter())) {
          final link = normalizeLink(raw);
          if (link == null) continue;
          final key = _deduplicationKey(link);
          incoming.remove(key);
          if (!existingSeen.add(key)) continue;
          final size = utf8.encode(link).length + 1;
          if (count >= maxEntries || bytes + size > maxStorageBytes) break;
          writeLink(link);
        }
      }
      for (final link in incoming.values) {
        final size = utf8.encode(link).length + 1;
        if (count >= maxEntries || bytes + size > maxStorageBytes) break;
        writeLink(link);
      }
      await sink.flush();
    } catch (_) {
      await sink.close();
      if (await temp.exists()) await temp.delete();
      rethrow;
    }
    await sink.close();

    // Android/Linux rename replaces the destination atomically; on failure the
    // previous cache remains untouched.
    try {
      await temp.rename(file.path);
    } catch (_) {
      if (await temp.exists()) await temp.delete();
      rethrow;
    }
    final savedCursor = (await metadata())['cursorBytes'];
    await _writeMetadata(
      source: source,
      count: count,
      bytes: bytes,
      cursorBytes: savedCursor is num ? savedCursor.toInt() : 0,
    );
    return count;
  }

  static Future<void> _writeMetadata({
    required String source,
    required int count,
    required int bytes,
    int cursorBytes = 0,
  }) async {
    await _writeMetadataMap(<String, Object?>{
      'schema': 2,
      'source': source.length > 80 ? source.substring(0, 80) : source,
      'count': count,
      'bytes': bytes,
      'maxEntries': maxEntries,
      'maxStorageBytes': maxStorageBytes,
      'cursorBytes': cursorBytes < 0 ? 0 : cursorBytes,
      'updatedAt': DateTime.now().toUtc().toIso8601String(),
    });
  }

  static Future<void> _writeMetadataMap(Map<String, Object?> data) async {
    final file = File('${(await directory()).path}/$_metadataFileName');
    final temp = File('${file.path}.tmp');
    try {
      await temp.writeAsString(jsonEncode(data), flush: true);
      await temp.rename(file.path);
    } catch (_) {
      if (await temp.exists()) await temp.delete();
      rethrow;
    }
  }

  static Future<Map<String, Object?>> metadata() async {
    try {
      final file = File('${(await directory()).path}/$_metadataFileName');
      if (!await file.exists() || await file.length() > maxMetadataBytes) {
        return <String, Object?>{};
      }
      final decoded = jsonDecode(await file.readAsString());
      if (decoded is Map) return Map<String, Object?>.from(decoded);
    } catch (_) {}
    return <String, Object?>{};
  }

  static Future<void> clear() async {
    final file = await _configFile();
    if (await file.exists()) await file.delete();
    final temp = File('${file.path}.tmp');
    if (await temp.exists()) await temp.delete();
    final metadata = File('${(await directory()).path}/$_metadataFileName');
    if (await metadata.exists()) await metadata.delete();
    final metadataTemp = File('${metadata.path}.tmp');
    if (await metadataTemp.exists()) await metadataTemp.delete();
  }
}

class FreshResourceCursor {
  FreshResourceCursor(this._lines, {this.byteOffset = 0});

  final StreamIterator<String> _lines;
  bool isDone = false;
  bool _closed = false;
  int position = 0;
  int byteOffset;

  Future<List<String>> nextPage({
    int limit = FreshResourceStore.defaultPageSize,
  }) async {
    if (_closed || isDone || limit <= 0) return <String>[];
    final pageLimit = limit.clamp(1, FreshResourceStore.maxPageSize).toInt();
    final page = <String>[];
    while (page.length < pageLimit && await _lines.moveNext()) {
      position++;
      byteOffset += utf8.encode(_lines.current).length + 1;
      final link = FreshResourceStore.normalizeLink(_lines.current);
      if (link != null) page.add(link);
    }
    if (page.length < pageLimit) isDone = true;
    return page;
  }

  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    await _lines.cancel();
  }
}
).hasMatch(hostPort.substring(colon + 1));
      final host = hasNumericPort
          ? hostPort.substring(0, colon)
          : hostPort;
      final suffix = hasNumericPort ? hostPort.substring(colon) : '';
      normalizedHostPort = host.toLowerCase() + suffix;
    }

    final normalizedAuthority = userInfo + normalizedHostPort;
    return '$scheme://$normalizedAuthority${remainder.substring(authorityLength)}';
  }

  static List<String> normalizeLinks(Iterable<String> values) {
    final seen = <String>{};
    final result = <String>[];
    var bytes = 0;
    for (final value in values) {
      final link = normalizeLink(value);
      if (link == null || !seen.add(_deduplicationKey(link))) continue;
      final size = utf8.encode(link).length + 1;
      if (result.length >= maxEntries || bytes + size > maxStorageBytes) break;
      result.add(link);
      bytes += size;
    }
    return result;
  }

  /// Opens a sequential cursor. Keep it between page reads to avoid rescanning
  /// the start of the file for each batch.
  static Future<int> get storageBytes async {
    final file = await _configFile();
    return await file.exists() ? file.length() : 0;
  }

  static Future<FreshResourceCursor?> openCursor({int? startAtByte}) async {
    final file = await _configFile();
    if (!await file.exists()) return null;
    final length = await file.length();
    var offset = startAtByte;
    if (offset == null) {
      final saved = (await metadata())['cursorBytes'];
      offset = saved is num ? saved.toInt() : 0;
    }
    if (offset < 0 || offset >= length) offset = 0;
    // Arbitrary offsets must be aligned to a line boundary. Saved cursors are
    // already aligned, while external callers may supply any byte position.
    if (offset > 0) {
      final handle = await file.open();
      try {
        await handle.setPosition(offset - 1);
        final previous = await handle.readByte();
        if (previous != 10) {
          while (await handle.position() < length) {
            if (await handle.readByte() == 10) break;
          }
        }
        offset = await handle.position();
      } finally {
        await handle.close();
      }
    }
    final stream = file.openRead(offset).transform(utf8.decoder).transform(const LineSplitter());
    return FreshResourceCursor(StreamIterator<String>(stream), byteOffset: offset);
  }

  static Future<void> saveCursor(int byteOffset) async {
    final config = await _configFile();
    final length = await config.exists() ? await config.length() : 0;
    final safeOffset = byteOffset.clamp(0, length).toInt();
    final data = await metadata();
    data['cursorBytes'] = safeOffset;
    await _writeMetadataMap(data);
  }

  /// Compatibility API for small consumers. Production offline scanning uses
  /// openCursor() and bounded pages instead.
  static Future<List<String>> readLinks() async {
    final cursor = await openCursor(startAtByte: 0);
    if (cursor == null) return <String>[];
    final values = <String>[];
    try {
      while (!cursor.isDone) {
        values.addAll(await cursor.nextPage());
      }
    } finally {
      await cursor.close();
    }
    return values;
  }

  static Future<int> saveSnapshot(
    Iterable<String> links, {
    String source = 'online',
  }) async {
    final file = await _configFile();
    final temp = File('${file.path}.tmp');
    final sink = temp.openWrite();
    final seen = <String>{};
    var count = 0;
    var bytes = 0;
    var closed = false;
    try {
      for (final raw in links) {
        final link = normalizeLink(raw);
        if (link == null || !seen.add(link)) continue;
        final size = utf8.encode(link).length + 1;
        if (count >= maxEntries || bytes + size > maxStorageBytes) break;
        sink.writeln(link);
        count++;
        bytes += size;
      }
      await sink.flush();
      await sink.close();
      closed = true;
      await temp.rename(file.path);
      await _writeMetadata(source: source, count: count, bytes: bytes, cursorBytes: 0);
      return count;
    } catch (_) {
      if (!closed) await sink.close();
      if (await temp.exists()) await temp.delete();
      rethrow;
    }
  }

  /// Streaming merge: RAM use scales with the incoming batch, not the
  /// existing offline file. Existing entries win on exact duplicates; case
  /// differences are preserved because credentials and query values are case-sensitive.
  static Future<int> merge(
    Iterable<String> links, {
    String source = 'online',
  }) async {
    final incoming = <String, String>{};
    for (final raw in links) {
      final link = normalizeLink(raw);
      if (link != null) incoming.putIfAbsent(link, () => link);
    }

    final file = await _configFile();
    final temp = File('${file.path}.tmp');
    final sink = temp.openWrite();
    var count = 0;
    var bytes = 0;

    void writeLink(String link) {
      sink.writeln(link);
      count++;
      bytes += utf8.encode(link).length + 1;
    }

    try {
      if (await file.exists()) {
        await for (final raw in file.openRead().transform(utf8.decoder).transform(const LineSplitter())) {
          final link = normalizeLink(raw);
          if (link == null) continue;
          incoming.remove(link);
          final size = utf8.encode(link).length + 1;
          if (count >= maxEntries || bytes + size > maxStorageBytes) break;
          writeLink(link);
        }
      }
      for (final link in incoming.values) {
        final size = utf8.encode(link).length + 1;
        if (count >= maxEntries || bytes + size > maxStorageBytes) break;
        writeLink(link);
      }
      await sink.flush();
    } catch (_) {
      await sink.close();
      if (await temp.exists()) await temp.delete();
      rethrow;
    }
    await sink.close();

    // Android/Linux rename replaces the destination atomically; on failure the
    // previous cache remains untouched.
    try {
      await temp.rename(file.path);
    } catch (_) {
      if (await temp.exists()) await temp.delete();
      rethrow;
    }
    final savedCursor = (await metadata())['cursorBytes'];
    await _writeMetadata(
      source: source,
      count: count,
      bytes: bytes,
      cursorBytes: savedCursor is num ? savedCursor.toInt() : 0,
    );
    return count;
  }

  static Future<void> _writeMetadata({
    required String source,
    required int count,
    required int bytes,
    int cursorBytes = 0,
  }) async {
    await _writeMetadataMap(<String, Object?>{
      'schema': 2,
      'source': source.length > 80 ? source.substring(0, 80) : source,
      'count': count,
      'bytes': bytes,
      'maxEntries': maxEntries,
      'maxStorageBytes': maxStorageBytes,
      'cursorBytes': cursorBytes < 0 ? 0 : cursorBytes,
      'updatedAt': DateTime.now().toUtc().toIso8601String(),
    });
  }

  static Future<void> _writeMetadataMap(Map<String, Object?> data) async {
    final file = File('${(await directory()).path}/$_metadataFileName');
    final temp = File('${file.path}.tmp');
    try {
      await temp.writeAsString(jsonEncode(data), flush: true);
      await temp.rename(file.path);
    } catch (_) {
      if (await temp.exists()) await temp.delete();
      rethrow;
    }
  }

  static Future<Map<String, Object?>> metadata() async {
    try {
      final file = File('${(await directory()).path}/$_metadataFileName');
      if (!await file.exists() || await file.length() > maxMetadataBytes) {
        return <String, Object?>{};
      }
      final decoded = jsonDecode(await file.readAsString());
      if (decoded is Map) return Map<String, Object?>.from(decoded);
    } catch (_) {}
    return <String, Object?>{};
  }

  static Future<void> clear() async {
    final file = await _configFile();
    if (await file.exists()) await file.delete();
    final temp = File('${file.path}.tmp');
    if (await temp.exists()) await temp.delete();
    final metadata = File('${(await directory()).path}/$_metadataFileName');
    if (await metadata.exists()) await metadata.delete();
    final metadataTemp = File('${metadata.path}.tmp');
    if (await metadataTemp.exists()) await metadataTemp.delete();
  }
}

class FreshResourceCursor {
  FreshResourceCursor(this._lines, {this.byteOffset = 0});

  final StreamIterator<String> _lines;
  bool isDone = false;
  bool _closed = false;
  int position = 0;
  int byteOffset;

  Future<List<String>> nextPage({
    int limit = FreshResourceStore.defaultPageSize,
  }) async {
    if (_closed || isDone || limit <= 0) return <String>[];
    final pageLimit = limit.clamp(1, FreshResourceStore.maxPageSize).toInt();
    final page = <String>[];
    while (page.length < pageLimit && await _lines.moveNext()) {
      position++;
      byteOffset += utf8.encode(_lines.current).length + 1;
      final link = FreshResourceStore.normalizeLink(_lines.current);
      if (link != null) page.add(link);
    }
    if (page.length < pageLimit) isDone = true;
    return page;
  }

  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    await _lines.cancel();
  }
}
