"""Provider catalog for the Android-only KING AI runtime.

Local inference lives in lib/king_local_ai.dart via llama.cpp. Hosted routes
are opt-in and remain disabled unless their exact free quota and model price
are verified by the fail-closed policy.
"""
from dataclasses import dataclass
from .policy import authorize_provider


@dataclass(frozen=True)
class Provider:
    id: str
    tier: str
    billing_mode: str
    status: str
    note: str


CATALOG = (
    Provider(
        "android_llama_cpp", "free", "none", "implemented_in_flutter",
        "On-device GGUF inference; no API key or network charge.",
    ),
    Provider(
        "groq_free", "free", "free_only", "not_connected",
        "Free route only; exact model and current quota must be verified.",
    ),
    Provider(
        "cloudflare_workers_ai_free", "free", "free_only", "not_connected",
        "Free allowance only; paid models/routes are forbidden.",
    ),
    Provider(
        "openrouter_free", "free", "free_only", "free_route_verified",
        "Exact route openrouter/free; no-credit 50 requests/day ceiling.",
    ),
)


def provider_status():
    return [p.__dict__ for p in CATALOG]


def assert_free_route(provider_id, tier="free", billing_mode="free_only"):
    decision = authorize_provider(provider_id, tier, billing_mode)
    if not decision.allowed:
        raise PermissionError(decision.reason)
