import 'dart:async';
import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

/// Central fail-closed cost policy for every hosted KING AI inference route.
///
/// A provider name, API key, or successful model-list request does not prove
/// that a particular model has a zero-cost entitlement. Only exact model IDs
/// entered here after current official quota/pricing verification may run.
/// An empty registry intentionally disables hosted inference rather than
/// risking an unexpected charge. Official browser products remain available
/// through their normal sign-in and account controls.
class KingAiProviderCostPolicy {
  KingAiProviderCostPolicy._();

  /// Exact model IDs with verified, ongoing zero-cost access.
  ///
  /// OpenRouter's official free-model collection documents `openrouter/free`
  /// as a router that selects only a free model; the no-credit free variant
  /// has a 50-request/day baseline. Do not add any paid fallback or wildcard.
  /// Other providers remain empty until their exact route and ongoing quota
  /// are verified from current official terms.
  static const Map<String, Set<String>> verifiedFreeModels = <String, Set<String>>{
    'groq': <String>{},
    'openrouter': <String>{'openrouter/free'},
    'cloudflare_workers_ai': <String>{},
  };

  static const int openRouterFreeRequestsPerMinute = 20;
  static const int openRouterFreeRequestsPerDay = 50;
  static const String _budgetStorageKey = 'king_ai_openrouter_free_budget_v1';
  static const FlutterSecureStorage _secureStorage = FlutterSecureStorage(
    aOptions: AndroidOptions(encryptedSharedPreferences: true),
  );
  static Future<void> _budgetTail = Future<void>.value();

  static List<int> recentOpenRouterRequestTimestamps({
    required List<int> requestTimestampsMs,
    required int nowEpochMs,
  }) =>
      requestTimestampsMs
          .where((timestamp) => nowEpochMs - timestamp < 60000)
          .toList(growable: true);

  static bool canReserveOpenRouterRequest({
    required int requestsToday,
    required List<int> requestTimestampsMs,
    required int nowEpochMs,
  }) =>
      requestsToday < openRouterFreeRequestsPerDay &&
      recentOpenRouterRequestTimestamps(
            requestTimestampsMs: requestTimestampsMs,
            nowEpochMs: nowEpochMs,
          ).length <
          openRouterFreeRequestsPerMinute;

  /// Persist a local hard ceiling matching OpenRouter's documented no-credit
  /// free-variant limits. Reserve before the HTTP request so failures count.
  /// A storage error fails closed; no network request is sent.
  static Future<void> reserveOpenRouterFreeRequest() {
    final completer = Completer<void>();
    final previous = _budgetTail;
    _budgetTail = completer.future;
    return () async {
      await previous;
      try {
        final now = DateTime.now().toUtc();
        final nowEpochMs = now.millisecondsSinceEpoch;
        final day = now.toIso8601String().substring(0, 10);
        final encoded = await _secureStorage.read(key: _budgetStorageKey);
        var oldDay = '';
        var dayCount = 0;
        var timestamps = <int>[];
        if (encoded != null && encoded.isNotEmpty) {
          final decoded = jsonDecode(encoded);
          if (decoded is! Map ||
              decoded['day'] is! String ||
              decoded['dayCount'] is! int) {
            throw const FormatException('Corrupt OpenRouter free-budget record');
          }
          oldDay = decoded['day'] as String;
          dayCount = decoded['dayCount'] as int;
          final savedTimestamps = decoded['requestTimestampsMs'];
          if (savedTimestamps is List &&
              savedTimestamps.every((value) => value is int)) {
            timestamps = savedTimestamps.cast<int>().toList(growable: true);
          } else if (decoded['minute'] is int &&
              decoded['minuteCount'] is int) {
            // Migrate the previous fixed-minute schema conservatively. If its
            // last minute could overlap the current rolling window, treat every
            // recorded request as recent for one full minute.
            final legacyMinute = decoded['minute'] as int;
            final legacyCount = decoded['minuteCount'] as int;
            if (legacyMinute < 0 ||
                legacyCount < 0 ||
                legacyCount > openRouterFreeRequestsPerMinute) {
              throw const FormatException('Corrupt legacy OpenRouter budget');
            }
            final legacyMinuteEnd = (legacyMinute + 1) * 60000;
            if (oldDay == day && nowEpochMs - legacyMinuteEnd < 60000) {
              timestamps = List<int>.filled(legacyCount, nowEpochMs);
            }
          } else {
            throw const FormatException('Missing OpenRouter request history');
          }
          if (oldDay.isNotEmpty &&
              !RegExp(r'^\\d{4}-\\d{2}-\\d{2}
        }
        if (dayCount < 0 || timestamps.any((value) => value < 0)) {
          throw const FormatException('Negative OpenRouter free-budget counter');
        }
        // A backwards device-clock jump must never reset the daily allowance.
        if (oldDay.isNotEmpty && day.compareTo(oldDay) < 0) {
          throw StateError(
            'ساعت دستگاه به عقب برگشته است؛ برای جلوگیری از دورزدن سهمیه رایگان، درخواست ابری موقتاً متوقف شد.',
          );
        }
        if (oldDay != day) {
          dayCount = 0;
          timestamps = <int>[];
        }
        timestamps = recentOpenRouterRequestTimestamps(
          requestTimestampsMs: timestamps,
          nowEpochMs: nowEpochMs,
        );
        if (!canReserveOpenRouterRequest(
          requestsToday: dayCount,
          requestTimestampsMs: timestamps,
          nowEpochMs: nowEpochMs,
        )) {
          throw StateError(
            'سهمیه رایگان محلی OpenRouter به سقف ۵۰ درخواست روزانه یا ۲۰ درخواست در بازه شناور ۶۰ ثانیه رسیده است. خرید اعتبار یا مسیر پولی فعال نمی‌شود.',
          );
        }
        timestamps.add(nowEpochMs);
        await _secureStorage.write(
          key: _budgetStorageKey,
          value: jsonEncode(<String, Object>{
            'day': day,
            'dayCount': dayCount + 1,
            'requestTimestampsMs': timestamps,
          }),
        );
      } finally {
        completer.complete();
      }
    }();
  }

  static bool isModelVerifiedFree(String providerId, String modelId) =>
      verifiedFreeModels[providerId]?.contains(modelId) ?? false;

  static bool isProviderEnabled(String providerId) =>
      verifiedFreeModels[providerId]?.isNotEmpty ?? false;

  static void requireProviderHasVerifiedFreeModel(String providerId) {
    final models = verifiedFreeModels[providerId];
    if (models == null || models.isEmpty) {
      throw StateError(
        'بارگذاری فایل متوقف شد: برای این ارائه‌دهنده هیچ مدل با سهمیه '
        'رایگانِ رسمی و تأییدشده ثبت نشده است. فایل به اینترنت ارسال نشد.',
      );
    }
  }

  static void requireVerifiedFreeModel(String providerId, String modelId) {
    if (!isModelVerifiedFree(providerId, modelId)) {
      throw StateError(
        'درخواست متوقف شد: رایگان‌بودن دائمی و سهمیه بدون هزینه این مدل '
        'به‌صورت رسمی تأیید نشده است. هیچ درخواست تولیدی ارسال نشد و '
        'هیچ هزینه‌ای نباید ایجاد شود.',
      );
    }
  }
}
).hasMatch(oldDay)) {
            throw const FormatException('Invalid OpenRouter budget day');
          }
          if (timestamps.length > openRouterFreeRequestsPerDay) {
            throw const FormatException('Oversized OpenRouter request history');
          }
        }
        if (dayCount < 0 || timestamps.any((value) => value < 0)) {
          throw const FormatException('Negative OpenRouter free-budget counter');
        }
        // A backwards device-clock jump must never reset the daily allowance.
        if (oldDay.isNotEmpty && day.compareTo(oldDay) < 0) {
          throw StateError(
            'ساعت دستگاه به عقب برگشته است؛ برای جلوگیری از دورزدن سهمیه رایگان، درخواست ابری موقتاً متوقف شد.',
          );
        }
        if (oldDay != day) {
          dayCount = 0;
          timestamps = <int>[];
        }
        timestamps = recentOpenRouterRequestTimestamps(
          requestTimestampsMs: timestamps,
          nowEpochMs: nowEpochMs,
        );
        if (!canReserveOpenRouterRequest(
          requestsToday: dayCount,
          requestTimestampsMs: timestamps,
          nowEpochMs: nowEpochMs,
        )) {
          throw StateError(
            'سهمیه رایگان محلی OpenRouter به سقف ۵۰ درخواست روزانه یا ۲۰ درخواست در بازه شناور ۶۰ ثانیه رسیده است. خرید اعتبار یا مسیر پولی فعال نمی‌شود.',
          );
        }
        timestamps.add(nowEpochMs);
        await _secureStorage.write(
          key: _budgetStorageKey,
          value: jsonEncode(<String, Object>{
            'day': day,
            'dayCount': dayCount + 1,
            'requestTimestampsMs': timestamps,
          }),
        );
      } finally {
        completer.complete();
      }
    }();
  }

  static bool isModelVerifiedFree(String providerId, String modelId) =>
      verifiedFreeModels[providerId]?.contains(modelId) ?? false;

  static bool isProviderEnabled(String providerId) =>
      verifiedFreeModels[providerId]?.isNotEmpty ?? false;

  static void requireProviderHasVerifiedFreeModel(String providerId) {
    final models = verifiedFreeModels[providerId];
    if (models == null || models.isEmpty) {
      throw StateError(
        'بارگذاری فایل متوقف شد: برای این ارائه‌دهنده هیچ مدل با سهمیه '
        'رایگانِ رسمی و تأییدشده ثبت نشده است. فایل به اینترنت ارسال نشد.',
      );
    }
  }

  static void requireVerifiedFreeModel(String providerId, String modelId) {
    if (!isModelVerifiedFree(providerId, modelId)) {
      throw StateError(
        'درخواست متوقف شد: رایگان‌بودن دائمی و سهمیه بدون هزینه این مدل '
        'به‌صورت رسمی تأیید نشده است. هیچ درخواست تولیدی ارسال نشد و '
        'هیچ هزینه‌ای نباید ایجاد شود.',
      );
    }
  }
}
