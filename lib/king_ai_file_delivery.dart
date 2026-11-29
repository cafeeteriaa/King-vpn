import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;
import 'package:path_provider/path_provider.dart';

import 'king_ai_free_policy.dart';

/// Downloads a user-requested public artifact and hands it to Android's
/// system share sheet. No AI inference or paid API is involved.
class KingAiFileDelivery {
  KingAiFileDelivery._();

  static const MethodChannel _channel = MethodChannel('king/share');
  static const int maxFileBytes = 512 * 1024 * 1024;
  static const int _maxRedirects = 4;

  static String sanitizeFileName(String input) {
    final leaf = input.replaceAll('\\', '/').split('/').last.trim();
    final safe = leaf
        .replaceAll(RegExp(r'[\x00-\x1f<>:"/\\|?*]'), '_')
        .replaceAll(RegExp(r'\.{2,}'), '.')
        .replaceAll(RegExp(r'^\.+'), '')
        .trim();
    if (safe.isEmpty || safe == '.' || safe == '..' || safe.length > 180) {
      throw FormatException('Invalid artifact filename');
    }
    return safe;
  }

  static Future<File> downloadPublicArtifact(
    Uri initialUri, {
    String? fileName,
    String? expectedSha256,
    void Function(int receivedBytes, int? totalBytes)? onProgress,
  }) async {
    requireKingAiFreeRequest(
      initialUri,
      KingAiFreeNetworkPurpose.publicArtifactDownload,
    );
    if (expectedSha256 != null &&
        !RegExp(r'^[a-fA-F0-9]{64}$').hasMatch(expectedSha256)) {
      throw ArgumentError('Expected SHA-256 must contain exactly 64 hex characters');
    }

    final client = http.Client();
    try {
      var uri = initialUri;
      late http.StreamedResponse response;
      var completed = false;
      for (var redirect = 0; redirect <= _maxRedirects; redirect++) {
        final request = http.Request('GET', uri)
          ..followRedirects = false
          ..headers['Accept'] = 'application/octet-stream, application/zip, image/*, video/*, text/*, */*'
          ..headers['User-Agent'] = 'KING-AI-Public-Artifact/1.0';
        response = await client.send(request).timeout(
          const Duration(seconds: 45),
        );
        if (response.statusCode >= 300 && response.statusCode < 400) {
          final location = response.headers['location'];
          await response.stream.drain<void>();
          if (location == null || redirect == _maxRedirects) {
            throw HttpException('Too many or invalid artifact redirects');
          }
          uri = uri.resolve(location);
          requireKingAiFreeRequest(
            uri,
            KingAiFreeNetworkPurpose.publicArtifactDownload,
          );
          continue;
        }
        if (response.statusCode != HttpStatus.ok) {
          await response.stream.drain<void>();
          throw HttpException(
            'Artifact server returned HTTP ' + response.statusCode.toString(),
          );
        }
        completed = true;
        break;
      }
      if (!completed) throw HttpException('Artifact redirect chain did not complete');

      final declaredLength = int.tryParse(
        response.headers['content-length'] ?? '',
      );
      if (declaredLength != null &&
          (declaredLength < 1 || declaredLength > maxFileBytes)) {
        await response.stream.drain<void>();
        throw FileSystemException('Artifact exceeds the 512 MiB download safety limit');
      }

      final suggestedName = fileName ??
          _fileNameFromDisposition(response.headers['content-disposition']) ??
          (uri.pathSegments.isEmpty ? null : uri.pathSegments.last);
      final outputName = sanitizeFileName(
        (suggestedName == null || suggestedName.isEmpty)
            ? 'king-ai-download.bin'
            : suggestedName,
      );
      final directory = await _exportDirectory();
      final target = File(directory.path + Platform.pathSeparator + outputName);
      if (await target.exists()) await target.delete();

      var received = 0;
      final sink = target.openWrite();
      try {
        await for (final chunk in response.stream.timeout(
          const Duration(seconds: 60),
        )) {
          received += chunk.length;
          if (received > maxFileBytes) {
            throw FileSystemException('Artifact exceeded the 512 MiB download safety limit');
          }
          sink.add(chunk);
          onProgress?.call(received, declaredLength);
        }
        await sink.flush();
      } catch (_) {
        await sink.close();
        if (await target.exists()) await target.delete();
        rethrow;
      }
      await sink.close();

      if (received == 0 ||
          (declaredLength != null && received != declaredLength)) {
        await target.delete();
        throw FileSystemException('Downloaded artifact is empty or incomplete');
      }
      if (expectedSha256 != null) {
        final digest = await sha256.bind(target.openRead()).first;
        if (digest.toString().toLowerCase() != expectedSha256.toLowerCase()) {
          await target.delete();
          throw FileSystemException('Artifact SHA-256 verification failed');
        }
      }
      return target;
    } finally {
      client.close();
    }
  }

  static Future<bool> shareFile(
    File source, {
    String mimeType = 'application/octet-stream',
    String subject = 'فایل از KING AI',
  }) async {
    if (!RegExp(r'^[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+$')
        .hasMatch(mimeType)) {
      throw ArgumentError('Invalid MIME type');
    }
    if (!await source.exists()) {
      throw FileSystemException('File not found', source.path);
    }
    final size = await source.length();
    if (size < 1 || size > maxFileBytes) {
      throw FileSystemException('File must be between 1 byte and 512 MiB');
    }

    final directory = await _exportDirectory();
    final name = sanitizeFileName(source.uri.pathSegments.last);
    final target = File(directory.path + Platform.pathSeparator + name);
    if (source.absolute.path != target.absolute.path) {
      if (await target.exists()) await target.delete();
      final sink = target.openWrite();
      try {
        await sink.addStream(source.openRead());
        await sink.flush();
      } catch (_) {
        await sink.close();
        if (await target.exists()) await target.delete();
        rethrow;
      }
      await sink.close();
    }

    final result = await _channel.invokeMethod<bool>('shareFile', {
      'path': target.path,
      'mimeType': mimeType,
      'subject': subject,
    });
    return result ?? false;
  }

  static Future<bool> downloadAndShare(
    Uri uri, {
    String? fileName,
    String? expectedSha256,
    String mimeType = 'application/octet-stream',
    void Function(int receivedBytes, int? totalBytes)? onProgress,
  }) async {
    final file = await downloadPublicArtifact(
      uri,
      fileName: fileName,
      expectedSha256: expectedSha256,
      onProgress: onProgress,
    );
    return shareFile(file, mimeType: mimeType);
  }

  static Future<Directory> _exportDirectory() async {
    final temporary = await getTemporaryDirectory();
    final directory = Directory(
      temporary.path + Platform.pathSeparator + 'king_ai_exports',
    );
    await directory.create(recursive: true);
    return directory;
  }

  static String? _fileNameFromDisposition(String? value) {
    if (value == null) return null;
    final utf8Name = RegExp(r"filename\*=UTF-8''([^;]+)", caseSensitive: false)
        .firstMatch(value)
        ?.group(1);
    if (utf8Name != null) return Uri.decodeComponent(utf8Name);
    return RegExp(r'filename="?([^";]+)"?', caseSensitive: false)
        .firstMatch(value)
        ?.group(1);
  }
}
