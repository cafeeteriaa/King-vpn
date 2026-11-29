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

  static bool canReserveOpenRouterRequest({
    required int requestsToday,
    required int requestsThisMinute,
  }) => requestsToday < openRouterFreeRequestsPerDay &&
      requestsThisMinute < openRouterFreeRequestsPerMinute;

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
        final day = now.toIso8601String().substring(0, 10);
        final minute = now.millisecondsSinceEpoch ~/ 60000;
        final encoded = await _secureStorage.read(key: _budgetStorageKey);
        var oldDay = '';
        var dayCount = 0;
        var oldMinute = -1;
        var minuteCount = 0;
        if (encoded != null && encoded.isNotEmpty) {
          final decoded = jsonDecode(encoded);
          if (decoded is! Map ||
              decoded['day'] is! String ||
              decoded['dayCount'] is! int ||
              decoded['minute'] is! int ||
              decoded['minuteCount'] is! int) {
            throw const FormatException('Corrupt OpenRouter free-budget record');
          }
          oldDay = decoded['day'] as String;
          dayCount = decoded['dayCount'] as int;
          oldMinute = decoded['minute'] as int;
          minuteCount = decoded['minuteCount'] as int;
        }
        if (dayCount < 0 || minuteCount < 0) {
          throw const FormatException('Negative OpenRouter free-budget counter');
        }
        if (oldDay != day) dayCount = 0;
        if (oldMinute != minute) minuteCount = 0;
        if (!canReserveOpenRouterRequest(
          requestsToday: dayCount,
          requestsThisMinute: minuteCount,
        )) {
          throw StateError('سهمیه رایگان محلی OpenRouter به سقف ۵۰ درخواست روزانه یا ۲۰ درخواست در دقیقه رسیده است. خرید اعتبار یا مسیر پولی فعال نمی‌شود.');
        }
        await _secureStorage.write(
          key: _budgetStorageKey,
          value: jsonEncode(<String, Object>{
            'day': day,
            'dayCount': dayCount + 1,
            'minute': minute,
            'minuteCount': minuteCount + 1,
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
