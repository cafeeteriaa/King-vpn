import 'package:flutter_test/flutter_test.dart';
import '../lib/king_ai_provider_cost_policy.dart';

void main() {
  group('KING AI hosted inference cost policy', () {
    test('unknown providers and unlisted models are denied', () {
      expect(KingAiProviderCostPolicy.isModelVerifiedFree('openai', 'gpt-model'), isFalse);
      expect(KingAiProviderCostPolicy.isModelVerifiedFree('groq', 'unknown-model'), isFalse);
      expect(KingAiProviderCostPolicy.isModelVerifiedFree('xai', 'grok-imagine-video-1.5'), isFalse);
      expect(KingAiProviderCostPolicy.isProviderEnabled('deepseek'), isFalse);
    });

    test('OpenRouter free router is explicitly enabled and paid IDs are not', () {
      expect(KingAiProviderCostPolicy.isModelVerifiedFree('openrouter', 'openrouter/free'), isTrue);
      expect(KingAiProviderCostPolicy.isProviderEnabled('openrouter'), isTrue);
      expect(KingAiProviderCostPolicy.isModelVerifiedFree('openrouter', 'openai/gpt-paid'), isFalse);
      expect(KingAiProviderCostPolicy.isModelVerifiedFree('openrouter', 'openrouter/auto'), isFalse);
    });

    test('OpenRouter local budget enforces the no-credit free limits', () {
      expect(KingAiProviderCostPolicy.openRouterFreeRequestsPerMinute, 20);
      expect(KingAiProviderCostPolicy.openRouterFreeRequestsPerDay, 50);
      const now = 120000;
      expect(
        KingAiProviderCostPolicy.canReserveOpenRouterRequest(
          requestsToday: 49,
          requestTimestampsMs: List<int>.generate(19, (i) => now - 1000 - i),
          nowEpochMs: now,
        ),
        isTrue,
      );
      expect(
        KingAiProviderCostPolicy.canReserveOpenRouterRequest(
          requestsToday: 50,
          requestTimestampsMs: const [],
          nowEpochMs: now,
        ),
        isFalse,
      );
      expect(
        KingAiProviderCostPolicy.canReserveOpenRouterRequest(
          requestsToday: 0,
          requestTimestampsMs: List<int>.generate(20, (i) => now - 1000 - i),
          nowEpochMs: now,
        ),
        isFalse,
      );
      expect(
        KingAiProviderCostPolicy.canReserveOpenRouterRequest(
          requestsToday: 0,
          requestTimestampsMs: List<int>.generate(20, (i) => now - 60001 - i),
          nowEpochMs: now,
        ),
        isTrue,
      );
      expect(
        KingAiProviderCostPolicy.canReserveOpenRouterRequest(
          requestsToday: 0,
          requestTimestampsMs: List<int>.filled(20, now + 5000),
          nowEpochMs: now,
        ),
        isFalse,
      );
    });

    test('a model requires an exact provider and exact model match', () {
      expect(
        () => KingAiProviderCostPolicy.requireVerifiedFreeModel('openai', 'gpt-model'),
        throwsStateError,
      );
      expect(
        () => KingAiProviderCostPolicy.requireVerifiedFreeModel('groq', 'model-with-free-suffix'),
        throwsStateError,
      );
    });

    test('file upload is denied before network access if provider has no certified free model', () {
      expect(
        () => KingAiProviderCostPolicy.requireProviderHasVerifiedFreeModel('gemini'),
        throwsStateError,
      );
      expect(
        () => KingAiProviderCostPolicy.requireProviderHasVerifiedFreeModel('deepseek'),
        throwsStateError,
      );
    });

    test('provider names and stored keys do not create free authorization', () {
      expect(KingAiProviderCostPolicy.isProviderEnabled('openai'), isFalse);
      expect(KingAiProviderCostPolicy.isProviderEnabled('anthropic'), isFalse);
      expect(KingAiProviderCostPolicy.isProviderEnabled('elevenlabs'), isFalse);
    });
  });
}
