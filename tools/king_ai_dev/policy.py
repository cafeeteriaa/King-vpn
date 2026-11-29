from dataclasses import dataclass
from pathlib import PurePosixPath
KNOWN_ONLINE_PROVIDER_IDS=frozenset({"openai","anthropic","gemini","deepseek","xai","moonshot","groq","openrouter","cloudflare_workers_ai","huggingface","replicate","fal","elevenlabs","stability","runway","luma","qwen","mistral","cohere","perplexity"})
NO_KEY_PROVIDER_IDS=frozenset({"android_llama_cpp"})
PROTECTED_ROOTS=("android/","ios/","pubspec.yaml","pubspec.lock","gradle/",".github/workflows/","android_src/")
ALLOWED_AGENT_ROOTS=("lib/","test/","tools/","docs/engineering/")
@dataclass(frozen=True)
class ProviderDecision:
 allowed:bool
 reason:str
def authorize_provider(provider_id,tier="unknown",billing_mode="unknown",*,api_key_present=False,account_usage_authorized=False,purchase_requested=False):
 """Allow existing keyed-account entitlements; never authorize a purchase."""
 normalized=provider_id.strip().lower()
 if purchase_requested:return ProviderDecision(False,"purchases, top-ups and plan upgrades are never authorized here")
 if normalized in NO_KEY_PROVIDER_IDS:return ProviderDecision(True,"on-device inference requires no provider key")
 if normalized not in KNOWN_ONLINE_PROVIDER_IDS:return ProviderDecision(False,"provider is not registered in the online provider catalog")
 if not api_key_present:return ProviderDecision(False,"an API key or an official no-key web route is required")
 if not account_usage_authorized:return ProviderDecision(False,"account usage was not authorized by the owner")
 return ProviderDecision(True,"the keyed provider account enforces its existing plan, quota and purchased credits; no purchase operation is allowed")
def authorize_model(provider_id,model_id,declared_cost_usd=None,free_marker=None,*,api_key_present=False,account_usage_authorized=False):
 decision=authorize_provider(provider_id,api_key_present=api_key_present,account_usage_authorized=account_usage_authorized)
 if not decision.allowed:return decision
 if not model_id or not isinstance(model_id,str):return ProviderDecision(False,"model identifier is missing")
 return ProviderDecision(True,"model use is delegated to the keyed account; purchase and top-up operations remain forbidden")
def authorize_path(path):
 p=PurePosixPath(path)
 if p.is_absolute() or ".." in p.parts or not path or "\\" in path:return False
 value=p.as_posix()
 if any(value==r or value.startswith(r) for r in PROTECTED_ROOTS):return False
 return any(value.startswith(r) for r in ALLOWED_AGENT_ROOTS)
def requires_owner_approval(action):
 return action in {"apply_patch","change_dependencies","change_native_vpn","change_security_policy","publish_release","merge_pull_request","write_main","configure_provider","purchase_credits","auto_top_up","upgrade_subscription"}
