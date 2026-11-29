# King AI local QLoRA runner setup

The training workflow does not call a hosted AI API and does not train on the Android phone. It creates a review-only adapter candidate on a dedicated machine that you control.

## One-time GitHub runner setup

1. Prepare a trusted Linux x64 machine with an NVIDIA GPU, a compatible NVIDIA driver/CUDA runtime, Python 3, and enough free disk space for the base checkpoint, dependencies, and checkpoints.
2. In the repository, open **Settings → Actions → Runners → New self-hosted runner** and follow GitHub's Linux x64 installation/configuration commands on that machine.
3. Add the custom runner labels **gpu** and **king-ai-training** (keep the default self-hosted, linux, and x64 labels). The workflow targets all five labels.
4. Keep this runner dedicated to this repository and do not allow untrusted pull-request code to execute on it. The workflow only trains from the default branch or an explicit manual dispatch.
5. Place a reviewed Hugging Face Transformers checkpoint on the runner. It must contain config.json, tokenizer files, and .safetensors or PyTorch weight files. A GGUF inference file from the Android app is not a training checkpoint.
6. In **Settings → Secrets and variables → Actions → Variables**, add KING_AI_BASE_MODEL_PATH with the absolute local path to that checkpoint. This is a path on the runner, not a downloadable URL or secret.
7. Ensure at least five accepted examples exist in data/king_ai_accepted_repairs.jsonl. Examples are collected only from merged, CI-green, allowlisted repair PRs and are screened for secrets.

## Run and verify

- Once a verified-dataset PR is merged into `main`, the resulting push to `data/king_ai_accepted_repairs.jsonl` can trigger the training workflow. The dataset collector does not dispatch training directly: it first creates a data-only PR, and that PR must be reviewed and merged. The push-triggered job runs only when `KING_AI_BASE_MODEL_PATH` is configured; otherwise use manual dispatch from `main` and provide the required local model path.
- You can also start **Actions → King AI Local QLoRA Training → Run workflow** and provide the local model path, dataset path, and bounded step count.
- The workflow prepares deterministic train/evaluation splits, performs a CUDA/model/dataset preflight, trains an isolated adapter, verifies its SHA-256 manifest, and uploads a candidate artifact.
- The artifact is not installed in King VPN. Conversion to the app's GGUF format, held-out repair benchmarks, security review, signature verification, device testing, and rollback validation remain mandatory before a model update.

## Why this cannot be fully provisioned by a repository commit

GitHub does not provide a GPU machine merely because a workflow requests the gpu label. A repository maintainer must attach a trusted GPU runner and place the model checkpoint on its local disk. The workflow now checks these prerequisites early and reports actionable failures instead of reaching the expensive training step with an unusable environment.

## Exact workflow contract — 2026-11-29

### Triggers and trust boundary

- Automatic training is triggered only by a push to `main` that changes `data/king_ai_accepted_repairs.jsonl`. The job is skipped unless `KING_AI_BASE_MODEL_PATH` is configured.
- Manual `workflow_dispatch` is also supported, but the workflow job still requires `github.ref == refs/heads/main`. The `base_model_path` input is required; dataset path defaults to `data/king_ai_accepted_repairs.jsonl`; `max_steps` defaults to 500.
- The repair collector runs only when a `king-ai/*` PR from the same repository is merged into `main`. It requires 1–3 changed files from an explicit allowlist, all checks successful on the exact PR head SHA, and an independent human approval for that exact SHA. It then scans task/source/target text for secrets and appends a deduplicated record.
- The collector creates a data-only branch and PR. Training does not start from the collector job itself; the dataset PR must first be reviewed and merged to `main`.

### Model, dataset and resource requirements

- The model path must resolve inside `KING_AI_MODEL_ROOT` (default `/models`) and outside the checked-out repository. It must be an existing Hugging Face Transformers directory with `config.json` and local `.safetensors` or `pytorch_model*.bin` weights. GGUF inference files are not training inputs.
- The dataset must be a regular JSONL file directly inside the repository's `data/` directory. Absolute paths, nested paths and symlinks resolving outside that directory are rejected.
- At least five non-empty JSONL examples are required. The preparation script creates deterministic train/evaluation splits and preserves at least two training examples at the five-example minimum.
- The runner preflight requires an available NVIDIA CUDA GPU, at least **10 GiB free VRAM** and **12 GiB free disk space**. The workflow timeout is 360 minutes.
- `max_steps` is restricted to 50–5000; the default is 500. The current trainer uses 4-bit NF4 with double quantization, LoRA rank 16 / alpha 32 / dropout 0.05, an 8,192-token sequence length, batch size 1 and gradient accumulation 8.

### Candidate-only output

- Model and dataset loading are offline during training; the workflow disables Hugging Face Hub, Transformers, Datasets network access and Weights & Biases reporting.
- The candidate includes the adapter, tokenizer, evaluation metrics and a SHA-256 manifest. The verification step rejects an invalid manifest or any candidate marked for deployment.
- The artifact is uploaded for independent review with a 30-day retention period. No model is merged into the app, converted to GGUF, signed, deployed or promoted by this workflow.

### Current provisioning evidence

- The repository workflow defines the required self-hosted runner labels, but GitHub does not provision that GPU runner automatically.
- No successful GPU-runner registration, QLoRA training run or candidate artifact was verified during this development pass. Treat the runner and training environment as **NOT VERIFIED** until a real workflow run completes its GPU preflight, training, manifest verification and artifact upload.

