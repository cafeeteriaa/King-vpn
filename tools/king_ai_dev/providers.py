import json, urllib.request
from dataclasses import dataclass
from .policy import authorize_provider

@dataclass(frozen=True)
class Provider:
    id: str; tier: str; billing_mode: str; status: str; note: str

CATALOG=(
 Provider("ollama_local","free","none","available_if_installed","Local inference; no API key or cloud billing."),
 Provider("groq_free","free","free_only","not_connected","Free-tier API only; adapter and key setup required."),
 Provider("cloudflare_workers_ai_free","free","free_only","not_connected","Free allowance only; adapter and account setup required."),
 Provider("openrouter_free","free","free_only","not_connected","Free model IDs only; paid model IDs must be rejected."),
)
def provider_status(): return [p.__dict__ for p in CATALOG]
def assert_free_route(provider_id,tier="free",billing_mode="free_only"):
    decision=authorize_provider(provider_id,tier,billing_mode)
    if not decision.allowed: raise PermissionError(decision.reason)

def ollama_chat(prompt,model,endpoint="http://127.0.0.1:11434",timeout=120):
    from urllib.parse import urlparse
    parsed=urlparse(endpoint)
    if parsed.scheme!="http" or parsed.hostname not in ("127.0.0.1","::1","localhost"):
        raise ValueError("Ollama endpoint must be local loopback HTTP")
    if not model or any(x in model.lower() for x in ("gemini","paid","premium")):
        raise PermissionError("model is not permitted by KING AI policy")
    body=json.dumps({"model":model,"messages":[{"role":"user","content":prompt}],"stream":False}).encode()
    req=urllib.request.Request(endpoint.rstrip("/")+"/api/chat",data=body,
        headers={"Content-Type":"application/json"},method="POST")
    with urllib.request.urlopen(req,timeout=timeout) as response: payload=json.loads(response.read(4_000_000))
    content=payload.get("message",{}).get("content")
    if not isinstance(content,str): raise RuntimeError("Ollama returned an invalid response")
    return content
