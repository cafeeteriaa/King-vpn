"""Provider catalog for the Android-only KING AI runtime.

Local inference lives in lib/king_local_ai.dart via llama.cpp/Android JNI.
This Python package is a repository-side coordinator utility; it does not run
inside Android and deliberately does not start an Ollama server.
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

CATALOG=(
 Provider("android_llama_cpp","free","none","implemented_in_flutter","On-device GGUF inference through local_inference_flutter/llama.cpp; no API key."),
 Provider("groq_free","free","free_only","not_connected","Optional free-tier API only; disabled until owner connects and verifies quota."),
 Provider("cloudflare_workers_ai_free","free","free_only","not_connected","Optional free allowance only; paid models/routes forbidden."),
 Provider("openrouter_free","free","free_only","not_connected","Optional explicitly free model IDs only; paid IDs forbidden."),
)
def provider_status():
    return [p.__dict__ for p in CATALOG]

def assert_free_route(provider_id,tier="free",billing_mode="free_only"):
    decision=authorize_provider(provider_id,tier,billing_mode)
    if not decision.allowed: raise PermissionError(decision.reason)
