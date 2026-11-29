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
