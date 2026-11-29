# KING AI — Free-only provider and multi-agent policy

KING AI's independent local engineering capability is the baseline. Hosted
providers are optional collaborators, not a required brain or a substitute
for the on-device model. The repository-side Python coordinator is tooling,
not an Android daemon.

## Absolute zero-cost rule

- Hosted inference, file upload, image/video generation and music generation
  are permitted only when the exact provider route and exact model have a
  currently verified, ongoing zero-cost quota.
- A provider name, API key, successful authentication probe, free account
  label, trial credit, promotional credit or model-list response is not proof
  of zero-cost inference.
- Unknown prices, ambiguous quota terms, paid fallback routes, trial credits,
  metered usage and billing-enabled models fail closed.
- No purchase, payment, auto-top-up, credit purchase or subscription upgrade
  endpoint may ever be called by KING AI.
- No paid fallback is permitted when a free quota is exhausted or unavailable.
- The Python coordinator allowlist is limited to the on-device runtime and
  explicit free-only route IDs. Model authorization additionally requires an
  exact model ID, an explicit free marker and a declared price of exactly zero.
- OpenRouter's official free-model documentation states that the free variants
  have $0 input/output pricing and the no-credit free route is limited to 20
  requests per minute and 50 requests per day. The higher daily cap requires
  purchased credits and must never be enabled or used by KING AI.
- The Android hosted-inference gate uses an exact model-ID registry. Its only
  certified hosted text route is OpenRouter's `openrouter/free`; all other
  hosted models and cloud file uploads remain blocked until their own exact
  provider/model route and ongoing zero-cost quota are verified.
- Official provider web experiences may be opened for the user. The user must
  make any sign-in, plan, billing and submission decisions directly; opening a
  web page does not mean KING AI has an API entitlement or that the web product
  is free.

## Provider catalog and connection

- The catalog may list OpenAI, Claude, Gemini, DeepSeek, Grok, Kimi, Groq,
  OpenRouter, Cloudflare and additional providers as research targets.
- API keys may be stored in Android secure storage for future verified-free
  routes. A key alone never authorizes inference or file upload.
- Model discovery/authentication probes are separate from inference and do
  not certify the returned models as free.
- Every model's text, code, image, audio, video, music and file capabilities
  must be verified independently. Do not infer modality support from a brand
  or model family name.
- Provider adapters must call the central cost gate before any billable
  generation or upload request. The gate must fail before bytes or prompts
  are sent to the provider.

## Local engineering and team mode

- KING AI must continue to analyze, plan, write multilingual code, create
  tests, debug, review and integrate using its local resources.
- External agents are optional. Any delegated task must be bounded, isolated,
  auditable and independently reviewed before integration.
- The three review roles remain architecture/functionality, security/cost,
  and integration/regression. Reusing the same review result under multiple
  labels does not count as three reviews.
- A model's presence in a catalog or an increase in prompt length is not proof
  of improved intelligence. Use repeatable execution and quality benchmarks.

## File and privacy safety

- Preserve original file bytes locally. Cloud file transmission requires an
  explicit user action, an exact supported format and size limit, and a
  verified-free provider/model route.
- Unsupported formats remain preserved and exportable; never claim they were
  parsed or understood when no compatible reader exists.
- Do not silently upload user files. Use the provider's documented deletion
  operation after processing when available, while making clear that deletion
  requests do not prove immediate erasure from provider backups.
- Keys, private configurations, prompts and user files must never be written
  to Git, logs, analytics or unapproved diagnostics.

## Change and release authority

- Development-branch code and test changes may be prepared autonomously within
  the approved path scope.
- Main-branch writes, dependency/security-policy changes, release signing,
  merging and rollout to installed phones remain under explicit owner control.
- No CI, device test, provider quota, model quality, media result or production
  readiness may be claimed without direct evidence.

## Local archive processing

- The file vault uses a streaming archive reader for ZIP, 7z, TAR and GZIP. The direct dependency is pinned to published version
  0.9.0; it is pure Dart and MIT-licensed. Upstream CI includes VM tests on
  Linux/macOS/Windows and browser tests with dart2js/dart2wasm; KING VPN CI
  must still independently verify Android compilation and runtime behavior.
- Extraction runs into a new staging directory, checks normalized paths,
  rejects root-escape entries and duplicate paths, never materializes
  symlinks/hardlinks/devices/FIFOs, streams file bytes, verifies final sizes,
  enforces per-entry/total/container/entry-count ceilings, and atomically
  renames the staging directory only after complete success.
- Password-protected ZIP and 7z headers/entries can be unlocked after an
  in-app password prompt; the passphrase is held in memory only and is never
  saved to preferences, logs or provider requests.
- The original archive is never modified. Failed extraction removes staging
  output. No archive bytes are sent to hosted providers.
- RAR is currently inspect-only. The upstream RAR solid-folder decoder does
  not yet expose the same caller-controlled aggregate decode ceiling as 7z;
  extraction remains disabled until this resource-safety gap is closed.

### Archive dependency provenance

- `koni_archive:0.9.0` is MIT-licensed and pure Dart, but pub.dev lists its
  publisher as unverified and the corresponding upstream Git tag is unsigned.
- Its source and read-side resource controls were inspected, and the exact
  version is pinned rather than tracking a moving release. Upstream CI covers
  VM and browser targets, not Android; KING VPN Android CI remains mandatory.
- Do not automatically upgrade this dependency. Any version change requires
  a fresh source/license/provenance audit and archive regression tests.
