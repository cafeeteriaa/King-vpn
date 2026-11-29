import 'king_ai_research_policy.dart';

/// Network classes that KING AI may use without a paid AI/API dependency.
/// Unknown hosts and purposes are denied by default.
enum KingAiFreeNetworkPurpose {
  modelArtifact,
  repositoryApi,
  publicSearch,
  officialResearch,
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
