from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import PurePosixPath

# Only these explicitly free routes may be considered by the coordinator.
# A provider API key never authorizes a paid route or an unknown model price.
FREE_PROVIDER_IDS = frozenset({
    "android_llama_cpp",
    "groq_free",
    "cloudflare_workers_ai_free",
    "openrouter_free",
})
FREE_MODEL_IDS = {
    "openrouter_free": frozenset({"openrouter/free"}),
    "groq_free": frozenset(),
    "cloudflare_workers_ai_free": frozenset(),
    "android_llama_cpp": frozenset(),
}
PROTECTED_ROOTS = (
    "android/", "ios/", "pubspec.yaml", "pubspec.lock", "gradle/",
    ".github/workflows/", "android_src/",
)
ALLOWED_AGENT_ROOTS = ("lib/", "test/", "tools/", "docs/engineering/")


@dataclass(frozen=True)
class ProviderDecision:
    allowed: bool
    reason: str


def authorize_provider(provider_id, tier="unknown", billing_mode="unknown"):
    normalized = provider_id.strip().lower()
    if normalized not in FREE_PROVIDER_IDS:
        return ProviderDecision(False, "provider is not on the explicit free-only allowlist")
    if tier.lower() != "free":
        return ProviderDecision(False, "only an explicitly declared free tier is permitted")
    if billing_mode.lower() not in ("none", "free_only"):
        return ProviderDecision(False, "billing-capable routing is forbidden")
    return ProviderDecision(True, "explicit free-only provider route accepted")


def authorize_model(provider_id, model_id, declared_cost_usd, free_marker):
    decision = authorize_provider(provider_id, "free", "free_only")
    if not decision.allowed:
        return decision
    if not model_id or not isinstance(model_id, str):
        return ProviderDecision(False, "model identifier is missing")
    if model_id not in FREE_MODEL_IDS.get(provider_id, frozenset()):
        return ProviderDecision(False, "model ID is not in the exact verified-free registry")
    if free_marker is not True:
        return ProviderDecision(False, "model must be explicitly verified as free")
    try:
        cost = Decimal(str(declared_cost_usd))
    except (InvalidOperation, ValueError):
        return ProviderDecision(False, "unknown model price; fail closed")
    if cost != Decimal("0"):
        return ProviderDecision(False, "non-zero model price is forbidden")
    return ProviderDecision(True, "model is explicitly free with zero declared price")


def authorize_path(path):
    p = PurePosixPath(path)
    if p.is_absolute() or ".." in p.parts or not path or "\\" in path:
        return False
    value = p.as_posix()
    if any(value == root or value.startswith(root) for root in PROTECTED_ROOTS):
        return False
    return any(value.startswith(root) for root in ALLOWED_AGENT_ROOTS)


def requires_owner_approval(action):
    return action in {
        "apply_patch", "change_dependencies", "change_native_vpn",
        "change_security_policy", "publish_release", "merge_pull_request",
        "write_main", "configure_provider", "purchase_credits",
        "auto_top_up", "upgrade_subscription",
    }
