from dataclasses import dataclass
from pathlib import PurePosixPath
from decimal import Decimal, InvalidOperation

# Android is the only supported runtime target. Local inference is llama.cpp
# through the Flutter Android plugin, not a loopback Ollama server.
FREE_PROVIDER_IDS=frozenset({"android_llama_cpp","groq_free","cloudflare_workers_ai_free","openrouter_free"})
EXCLUDED_PROVIDER_IDS=frozenset({"gemini","gemini_api","google_ai_studio"})
PROTECTED_ROOTS=("android/","ios/","pubspec.yaml","pubspec.lock","gradle/",".github/workflows/","android_src/")
ALLOWED_AGENT_ROOTS=("lib/","test/","tools/","docs/engineering/")

@dataclass(frozen=True)
class ProviderDecision:
    allowed: bool
    reason: str

def authorize_provider(provider_id,tier,billing_mode):
    normalized=provider_id.strip().lower()
    if normalized in EXCLUDED_PROVIDER_IDS or "gemini" in normalized:
        return ProviderDecision(False,"provider explicitly excluded by owner policy")
    if normalized not in FREE_PROVIDER_IDS:
        return ProviderDecision(False,"provider is not on the explicit free allowlist")
    if tier.lower()!="free": return ProviderDecision(False,"only an explicitly declared free tier is permitted")
    if billing_mode.lower() not in ("none","free_only"):
        return ProviderDecision(False,"billing-capable routing is forbidden")
    return ProviderDecision(True,"free-only policy accepted")

def authorize_model(provider_id,model_id,declared_cost_usd,free_marker):
    decision=authorize_provider(provider_id,"free","free_only")
    if not decision.allowed: return decision
    if not model_id or "gemini" in model_id.lower():
        return ProviderDecision(False,"model is missing or explicitly excluded")
    if free_marker is not True:
        return ProviderDecision(False,"model must be explicitly identified as free")
    try: cost=Decimal(str(declared_cost_usd))
    except (InvalidOperation,ValueError): return ProviderDecision(False,"unknown model price; fail closed")
    if cost!=Decimal("0"): return ProviderDecision(False,"non-zero model price is forbidden")
    return ProviderDecision(True,"model is explicitly free with zero declared price")

def authorize_path(path):
    p=PurePosixPath(path)
    if p.is_absolute() or ".." in p.parts or not path or "\\" in path: return False
    value=p.as_posix()
    if any(value==r or value.startswith(r) for r in PROTECTED_ROOTS): return False
    return any(value.startswith(r) for r in ALLOWED_AGENT_ROOTS)

def requires_owner_approval(action):
    return action in {"apply_patch","change_dependencies","change_native_vpn","change_security_policy",
                      "publish_release","merge_pull_request","write_main","configure_provider"}
