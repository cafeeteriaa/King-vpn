from dataclasses import dataclass
from pathlib import PurePosixPath

FREE_PROVIDER_IDS=frozenset({"ollama_local","groq_free","cloudflare_workers_ai_free","openrouter_free"})
EXCLUDED_PROVIDER_IDS=frozenset({"gemini","gemini_api","google_ai_studio"})
PROTECTED_ROOTS=("android/","ios/","pubspec.yaml","pubspec.lock","gradle/",".github/workflows/","android_src/")
ALLOWED_AGENT_ROOTS=("lib/","test/","tools/","docs/engineering/")

@dataclass(frozen=True)
class ProviderDecision:
    allowed: bool
    reason: str

def authorize_provider(provider_id, tier, billing_mode):
    normalized=provider_id.strip().lower()
    if normalized in EXCLUDED_PROVIDER_IDS or "gemini" in normalized:
        return ProviderDecision(False,"provider explicitly excluded by owner policy")
    if normalized not in FREE_PROVIDER_IDS:
        return ProviderDecision(False,"provider is not on the explicit free allowlist")
    if tier.lower()!="free":
        return ProviderDecision(False,"only an explicitly declared free tier is permitted")
    if billing_mode.lower() not in ("none","free_only"):
        return ProviderDecision(False,"billing-capable routing is forbidden")
    return ProviderDecision(True,"free-only policy accepted")

def authorize_path(path):
    p=PurePosixPath(path)
    if p.is_absolute() or ".." in p.parts or not path or "\\" in path: return False
    value=p.as_posix()
    if any(value==r or value.startswith(r) for r in PROTECTED_ROOTS): return False
    return any(value.startswith(r) for r in ALLOWED_AGENT_ROOTS)

def requires_owner_approval(action):
    return action in {"apply_patch","change_dependencies","change_native_vpn","change_security_policy",
                      "publish_release","merge_pull_request","write_main","configure_provider"}
