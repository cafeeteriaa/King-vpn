"""Catalog of online AI APIs and the Android local model."""
from dataclasses import dataclass
from .policy import authorize_provider
@dataclass(frozen=True)
class Provider:
 id:str
 transport:str
 status:str
 modalities:tuple[str,...]
 note:str
CATALOG=(
 Provider("android_llama_cpp","local","implemented_in_flutter",("text","code"),"On-device GGUF inference; no key."),
 Provider("openai","https","catalog_api_probe",("text","code","image","audio"),"OpenAI API; model capabilities vary."),
 Provider("anthropic","https","catalog_api_probe",("text","code","image","documents"),"Claude APIs; model capabilities vary."),
 Provider("gemini","https","catalog_api_probe",("text","code","image","audio","video"),"Gemini API; model and account capabilities vary."),
 Provider("deepseek","https","catalog_api_probe",("text","reasoning","code"),"DeepSeek API; account limits apply."),
 Provider("xai","https","catalog_api_probe",("text","code","image"),"xAI API; model capabilities vary."),
 Provider("moonshot","https","catalog_api_probe",("text","code","image","documents"),"Kimi API; model capabilities vary."),
 Provider("groq","https","catalog_api_probe",("text","code","audio"),"Groq API; model capabilities vary."),
 Provider("openrouter","https","catalog_api_probe",("text","code","image","audio"),"OpenRouter routes; capability depends on model."),
 Provider("elevenlabs","https","catalog_api_probe",("music","speech","sound_effects"),"ElevenLabs audio and music API; account entitlement applies."),
)
def provider_status():
 return [dict(id=p.id,transport=p.transport,status=p.status,modalities=list(p.modalities),note=p.note) for p in CATALOG]
def authorize_route(provider_id,*,api_key_present=False,account_usage_authorized=False,purchase_requested=False):
 return authorize_provider(provider_id,api_key_present=api_key_present,account_usage_authorized=account_usage_authorized,purchase_requested=purchase_requested)
def assert_free_route(provider_id,tier="free",billing_mode="free_only"):
 """Legacy alias; no-key free routing is no longer the global policy."""
 return authorize_provider(provider_id,tier,billing_mode,api_key_present=False,account_usage_authorized=False)
