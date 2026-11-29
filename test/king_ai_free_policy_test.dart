import 'package:flutter_test/flutter_test.dart';
import '../lib/king_ai_free_policy.dart';

void main() {
  group('KING AI free-only network policy', () {
    test('allows only the pinned public GGUF model artifact', () {
      final model = Uri.parse(
        'https://huggingface.co/Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF/'
        'resolve/f86cb2c1fa58255f8052cc32aeede1b7482d4361/'
        'qwen2.5-coder-1.5b-instruct-q4_k_m.gguf',
      );
      expect(isAllowedKingAiFreeRequest(
        model, KingAiFreeNetworkPurpose.modelArtifact), isTrue);
      expect(isAllowedKingAiFreeRequest(
        model.replace(query: 'download=true'),
        KingAiFreeNetworkPurpose.modelArtifact), isFalse);
      expect(isAllowedKingAiFreeRequest(
        Uri.parse('https://huggingface.co/other/model.gguf'),
        KingAiFreeNetworkPurpose.modelArtifact), isFalse);
    });

    test('allows only the KING repository API and owner identity endpoint', () {
      expect(isAllowedKingAiFreeRequest(
        Uri.parse('https://api.github.com/user'),
        KingAiFreeNetworkPurpose.repositoryApi), isTrue);
      expect(isAllowedKingAiFreeRequest(
        Uri.parse('https://api.github.com/repos/cafeeteriaa/King-vpn/pulls?state=open'),
        KingAiFreeNetworkPurpose.repositoryApi), isTrue);
      expect(isAllowedKingAiFreeRequest(
        Uri.parse('https://api.github.com/repos/other/private/issues'),
        KingAiFreeNetworkPurpose.repositoryApi), isFalse);
      expect(isAllowedKingAiFreeRequest(
        Uri.parse('https://api.github.com/billing'),
        KingAiFreeNetworkPurpose.repositoryApi), isFalse);
    });

    test('allows public search and trusted official documentation only', () {
      expect(isAllowedKingAiFreeRequest(
        Uri.parse('https://www.google.com/search?q=flutter'),
        KingAiFreeNetworkPurpose.publicSearch), isTrue);
      expect(isAllowedKingAiFreeRequest(
        Uri.parse('https://docs.flutter.dev/platform-integration/android'),
        KingAiFreeNetworkPurpose.officialResearch), isTrue);
      expect(isAllowedKingAiFreeRequest(
        Uri.parse('https://random-blog.example/article'),
        KingAiFreeNetworkPurpose.officialResearch), isFalse);
    });

    test('denies known paid AI APIs and unsafe URI forms for every purpose', () {
      const paidHosts = <String>[
        'api.openai.com',
        'api.anthropic.com',
        'generativelanguage.googleapis.com',
        'api.groq.com',
        'openrouter.ai',
        'api.together.xyz',
        'api.fireworks.ai',
      ];
      for (final host in paidHosts) {
        final uri = Uri.https(host, '/v1/chat/completions');
        for (final purpose in KingAiFreeNetworkPurpose.values) {
          expect(isAllowedKingAiFreeRequest(uri, purpose), isFalse,
              reason: 'Paid provider $host must remain blocked');
        }
      }
      expect(isAllowedKingAiFreeRequest(
        Uri.parse('http://api.github.com/user'),
        KingAiFreeNetworkPurpose.repositoryApi), isFalse);
      expect(isAllowedKingAiFreeRequest(
        Uri.parse('https://user@api.github.com/user'),
        KingAiFreeNetworkPurpose.repositoryApi), isFalse);
      expect(isAllowedKingAiFreeRequest(
        Uri.parse('https://api.github.com:8443/user'),
        KingAiFreeNetworkPurpose.repositoryApi), isFalse);
    });
  });
}
