# KING AI — Internet provider and account-aware access policy
KING AI uses Android-native HTTPS APIs for online providers. The local llama.cpp
model remains optional. The repository-side Python coordinator is tooling,
not an Android service.
## Account authorization
- Without a key, KING AI may use local inference and provider web experiences
  opened in the user's browser; web products may still require sign-in.
- Supplying a provider API key authorizes use of that account's existing free
  allowance, active paid plan, pay-as-you-go access, or already-purchased
  credits, subject to the provider's own limits.
- KING AI must never call purchase, payment, auto-top-up, credit-purchase or
  subscription-upgrade endpoints. A key does not authorize those operations.
- Provider keys are stored in Android secure storage and never written to Git,
  diagnostics, analytics or application logs.
- The provider enforces account-level quota and billing. Model names alone do
  not prove a model is free.
- Billing/quota reporting is not uniformly available. Do not invent balances
  or prices when the provider does not expose them.
## Implemented Android provider connection scope
- Provider catalog and official docs/web links for OpenAI, Claude, Gemini,
  DeepSeek, Grok, Kimi, Groq and OpenRouter.
- Secure key save and deletion through Android encrypted preferences.
- Real HTTPS authentication probe by retrieving each provider's model list.
- Text-generation adapters for OpenAI-compatible chat endpoints (OpenAI,
  DeepSeek, xAI, Moonshot, Groq and OpenRouter), Anthropic Messages and Gemini
  generateContent.
- Model identifiers are displayed without assuming every model supports all
  modalities.
- No-key web routes open official web products; sign-in may be required.
## Not implemented yet
- Automatic model routing and cross-provider conversation failover.
- Additional image/video/music/animation providers beyond the currently
  connected Grok image/video and ElevenLabs music adapters.
- DeepSeek document/image/text/spreadsheet upload and parsing, plus Gemini
  image/audio/video/PDF/text file upload and analysis. Cloud uploads are explicit,
  originals remain local, and deletion is requested after analysis.
- RAR/7Z local extraction and additional provider-specific file adapters still
  require implementation. Unsupported files remain preserved and exportable.
- Reliable per-account billing/quota introspection for every provider.
## Modality and file safety
Capabilities must be discovered per model and endpoint. Text, code, image,
audio, video and music are separate capability contracts. Do not send files
until accepted MIME types, size limits, retention terms and upload endpoint
are known. Preserve original bytes, stream large uploads and save outputs to
the KING AI file vault.
## Privacy and release policy
No key in URLs, source, logs, GitHub or diagnostics. No silent uploads. Cloud
file transmission requires explicit user action and a clear destination.
API calls may consume existing account allowance or paid entitlement, as
authorized by adding that provider key. No purchase or plan mutation is ever
permitted. Keep changes on a development branch and Draft PR until reviewed;
never merge or publish without owner approval.
