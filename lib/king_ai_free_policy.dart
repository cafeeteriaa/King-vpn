import 'dart:io';

import 'king_ai_research_policy.dart';

/// Network classes that KING AI may use without a paid AI/API dependency.
/// Unknown hosts and purposes are denied by default.
enum KingAiFreeNetworkPurpose {
  modelArtifact,
  repositoryApi,
  publicSearch,
  officialResearch,
  publicArtifactDownload,
}

bool isAllowedKingAiFreeRequest(
  Uri uri,
  KingAiFreeNetworkPurpose purpose,
) {
  if (uri.scheme != 'https' ||
      uri.userInfo.isNotEmpty ||
      uri.fragment.isNotEmpty ||
      (uri.hasPort && uri.port != 443)) {
    return false;
  }

  final host = uri.host.toLowerCase();
  switch (purpose) {
    case KingAiFreeNetworkPurpose.modelArtifact:
      return host == 'huggingface.co' &&
          RegExp(
            r'^/Qwen/Qwen2\.5-Coder-1\.5B-Instruct-GGUF/resolve/[a-f0-9]{40}/qwen2\.5-coder-1\.5b-instruct-q4_k_m\.gguf$',
          ).hasMatch(uri.path) &&
          uri.query.isEmpty;
    case KingAiFreeNetworkPurpose.repositoryApi:
      if (host != 'api.github.com') return false;
      return uri.path == '/user' ||
          uri.path.startsWith('/repos/cafeeteriaa/King-vpn/');
    case KingAiFreeNetworkPurpose.publicSearch:
      return host == 'www.google.com' && uri.path == '/search';
    case KingAiFreeNetworkPurpose.officialResearch:
      return isTrustedKingAiResearchUri(uri);
    case KingAiFreeNetworkPurpose.publicArtifactDownload:
      return _isSafePublicArtifactUri(uri);
  }
}

/// Throws before any request can reach an unapproved or potentially billable
/// provider. This is an allowlist, not a heuristic list of known paid vendors.
void requireKingAiFreeRequest(
  Uri uri,
  KingAiFreeNetworkPurpose purpose,
) {
  if (!isAllowedKingAiFreeRequest(uri, purpose)) {
    throw ArgumentError(
      'KING AI blocked a network request outside its free-only allowlist: '
      '${uri.host}${uri.path}',
    );
  }
}


/// Public file retrieval is not an AI inference/API call. It is allowed only
/// for user-requested HTTPS artifacts, never credentials, local hosts or
/// private/reserved DNS results or IP literals. Every redirect is revalidated.
bool _isSafePublicArtifactUri(Uri uri) {
  if (uri.scheme != 'https' || uri.userInfo.isNotEmpty ||
      uri.fragment.isNotEmpty || (uri.hasPort && uri.port != 443) ||
      uri.host.isEmpty) return false;
  final host = uri.host.toLowerCase();
  const blockedAiApiHosts = <String>{
    'api.openai.com', 'generativelanguage.googleapis.com', 'api.anthropic.com',
    'api.groq.com', 'openrouter.ai', 'api.together.xyz', 'api.fireworks.ai',
    'api.mistral.ai', 'api.cohere.ai',
    'api.deepseek.com', 'api.x.ai', 'api.perplexity.ai',
  };
  if (blockedAiApiHosts.any((blocked) => host == blocked || host.endsWith('.' + blocked))) return false;
  if (host == 'localhost' || host.endsWith('.localhost') ||
      host.endsWith('.local') || host.endsWith('.internal') ||
      host.endsWith('.home.arpa') || host.endsWith('.test') ||
      host.endsWith('.invalid') || host.endsWith('.example')) return false;
  final address = InternetAddress.tryParse(host);
  if (address == null) {
    return RegExp(r'^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$')
        .hasMatch(host);
  }
  return isAllowedKingAiPublicAddress(address);
}

/// Rejects private, loopback, link-local, multicast and reserved IP ranges
/// after DNS resolution, not only when the URL contains an IP literal.
bool isAllowedKingAiPublicAddress(InternetAddress address) {
  final bytes = address.rawAddress;
  if (address.type == InternetAddressType.IPv4) {
    final a = bytes[0], b = bytes[1];
    return !(a == 0 || a == 10 || a == 127 || a >= 224 ||
        (a == 100 && b >= 64 && b <= 127) ||
        (a == 169 && b == 254) || (a == 172 && b >= 16 && b <= 31) ||
        (a == 192 && b == 168) || (a == 192 && b == 0) ||
        (a == 198 && (b == 18 || b == 19)));
  }
  if (bytes.every((byte) => byte == 0) ||
      (bytes.take(15).every((byte) => byte == 0) && bytes[15] == 1) ||
      bytes[0] == 0xff ||
      (bytes[0] & 0xfe) == 0xfc ||
      (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80)) return false;
  final mappedV4 = bytes.take(10).every((byte) => byte == 0) &&
      bytes[10] == 0xff && bytes[11] == 0xff;
  if (mappedV4) {
    final a = bytes[12], b = bytes[13];
    return !(a == 0 || a == 10 || a == 127 || a >= 224 ||
        (a == 169 && b == 254) || (a == 172 && b >= 16 && b <= 31) ||
        (a == 192 && b == 168));
  }
  return true;
}
