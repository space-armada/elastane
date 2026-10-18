# LLM and Embedding Providers

Elastane uses external APIs for two purposes:

1. **Embedding** — convert text to vectors for similarity search
2. **Extraction** — use an LLM to extract structured facts, entities, and
   relationships from text

Both operations require provider credentials passed via environment variables.

## OpenAI (default)

The default and recommended provider for both embedding and extraction.

| Setting | Value |
|---------|-------|
| Environment variable | `OPENAI_API_KEY` |
| Default embedding model | `text-embedding-3-small` |
| Embedding dimensions | 1536 |
| Extraction model | `gpt-4o-mini` (chat completions) |
| Batch size | 2048 texts per request |
| Timeout | 30 seconds |

### Setup

```sh
export OPENAI_API_KEY="sk-..."
```

API keys are issued at
[platform.openai.com/api/keys](https://platform.openai.com/api/keys). API
billing is **separate** from a ChatGPT Plus subscription — Plus does not
grant API access, and API access does not require Plus. You'll need a paid
API account with billing configured before any embedding or extraction call
will succeed.

### Available embedding models

| Model | Dimensions | Notes |
|-------|-----------|-------|
| `text-embedding-3-small` | 1536 | Recommended. Good balance of quality and cost |
| `text-embedding-3-large` | 3072 | Higher quality, higher cost and storage |
| `text-embedding-ada-002` | 1536 | Legacy. Use `text-embedding-3-small` for new projects |

## Voyage AI

Anthropic's recommended embedding path. Good alternative if you're already in
the Anthropic ecosystem.

| Setting | Value |
|---------|-------|
| Environment variable | `VOYAGE_API_KEY` |
| Default batch size | 128 texts per request |
| Timeout | 30 seconds |

### Setup

```sh
export VOYAGE_API_KEY="pa-..."
```

### Available embedding models

| Model | Dimensions | Notes |
|-------|-----------|-------|
| `voyage-3` | 1024 | General-purpose |
| `voyage-3-lite` | 512 | Smaller, faster |
| `voyage-code-3` | 1024 | Optimized for code |

## Mistral

| Setting | Value |
|---------|-------|
| Environment variable | `MISTRAL_API_KEY` |
| Default batch size | 512 texts per request |
| Timeout | 30 seconds |

### Setup

```sh
export MISTRAL_API_KEY="..."
```

### Available embedding models

| Model | Dimensions | Notes |
|-------|-----------|-------|
| `mistral-embed` | 1024 | General-purpose |

## AWS Bedrock

Uses AWS credentials (not an API key) to access Titan embedding models.

| Setting | Value |
|---------|-------|
| Authentication | AWS credential chain (env vars, config files, IAM roles) |
| Region | Configured via `AWS_REGION` or AWS config |
| Default batch size | 25 texts per request |
| Timeout | 30 seconds |

### Setup

Configure AWS credentials using any standard method:

```sh
export AWS_ACCESS_KEY_ID="..."
export AWS_SECRET_ACCESS_KEY="..."
export AWS_REGION="us-east-1"
```

Or use `~/.aws/credentials` and `~/.aws/config` as usual.

### Available embedding models

| Model | Dimensions | Notes |
|-------|-----------|-------|
| `amazon.titan-embed-text-v2:0` | 1024 | Recommended |
| `amazon.titan-embed-text-v1` | 1536 | Legacy |

### Bedrock extraction

Bedrock is also an extraction backend, driving fact/entity/relationship
extraction and fact-resolution verification through the Converse API. Like
Bedrock embeddings, it authenticates through the AWS credential chain — so no
`--api-key-env` is needed. The flag is ignored on the `bedrock` arm; the chain
supplies both credentials and region.

```sh
elastane db extraction bedrock global.anthropic.claude-haiku-4-5-20251001-v1:0
```

The default is **Claude Haiku 4.5** — the current Haiku-tier Claude model,
Anthropic's fastest and cheapest, with reliable Converse tool use.

| Model | Notes |
|-------|-------|
| `global.anthropic.claude-haiku-4-5-20251001-v1:0` | Default. Cheapest, reliable Converse tool use |
| `anthropic.claude-sonnet-4-6` | Higher accuracy, higher cost |
| `amazon.nova-lite-v1:0` | Amazon in-house, low cost |
| `amazon.nova-pro-v1:0` | Amazon in-house, higher capability |

Two caveats:

- **Confirm tool use.** Structured output is obtained by forcing a Converse
  tool, so the chosen model must support Converse tool use — the Claude and
  Nova families do; older or text-only models do not. A model that ignores the
  forced tool fails loudly rather than returning garbage.
- **Inference profiles.** Current-generation Claude models are invoked through a
  cross-region inference profile, not the bare `anthropic.`-prefixed base model
  ID. The `global.` profile is the no-premium default (dynamic routing);
  regional profiles (`us.` / `eu.`) carry roughly a 10% premium and exist for
  data residency.

## OpenRouter

OpenRouter fronts dozens of embedding models — OpenAI, Google/Gemini, Qwen, and
open-source families — behind a single API key and an OpenAI-compatible
endpoint. Use it to reach Gemini or Qwen embedding models without a dedicated
backend for each.

| Setting | Value |
|---------|-------|
| Environment variable | `OPENROUTER_API_KEY` (pass explicitly via `--api-key-env`) |
| Endpoint | `https://openrouter.ai/api/v1` (OpenAI-compatible) |
| Default batch size | 2048 texts per request |
| Timeout | 30 seconds |

`openrouter` is its own provider, distinct from `openai`. The embedding model
lock keys on the provider name, not the endpoint, so `openai/text-embedding-3-small`
through OpenRouter is a different locked vector space than native OpenAI's
`text-embedding-3-small`. Pick one and stay on it for a given database.

### Setup

```sh
export OPENROUTER_API_KEY="sk-or-..."
```

Keys are issued at [openrouter.ai/keys](https://openrouter.ai/keys). Unlike the
other providers, no key env var is assumed by default — pass
`--api-key-env OPENROUTER_API_KEY` when configuring the database.

### Available embedding models

Model slugs use OpenRouter's `provider/model` format. Confirm the exact
dimensions a model supports on its OpenRouter page before configuring.

| Model | Dimensions | Notes |
|-------|-----------|-------|
| `openai/text-embedding-3-small` | 1536 | Distinct lock tuple from native OpenAI |
| `google/gemini-embedding-001` | variable | Matryoshka; dimension fixed at config time |
| `qwen/qwen3-embedding-8b` | variable | Matryoshka; dimension fixed at config time |
| `baai/bge-m3` | 1024 | Open-weight; broad multilingual coverage |

The configured `--dimensions` must match a width the chosen model actually
supports. Variable-dimension ("Matryoshka") models accept a range, but the value
you set is fixed at configuration time and locked thereafter — every stored
vector must share it. A mismatch between the configured dimensions and what the
model returns is rejected loudly rather than silently corrupting the vector
space.

### Multilingual embeddings

For corpora that span multiple languages, two OpenRouter models are good
starting points:

- `google/gemini-embedding-001` — strong cross-lingual retrieval across many
  languages. Matryoshka dimensions.
- `baai/bge-m3` — open-weight, trained on a very broad language set. Reaches
  lower-resource languages that English-centric models miss. 1024 dimensions,
  8K context.

Retrieval quality varies by language. Published benchmark scores are averages
and may not reflect any single language, especially a lower-resource one.
Evaluate a candidate on a representative sample of your own content before
committing.

### OpenRouter extraction

OpenRouter is also an extraction backend, driving fact/entity/relationship
extraction and fact-resolution verification through its OpenAI-compatible chat
endpoint. It reuses the same JSON-mode path as native OpenAI, so no extra wiring
is involved. Like the embedding arm, no key env var is assumed — pass
`--api-key-env OPENROUTER_API_KEY`.

```sh
elastane db extraction openrouter openai/gpt-5-mini --api-key-env OPENROUTER_API_KEY
```

The default is **`openai/gpt-5-mini`** — OpenAI's current small tier, reached
through OpenRouter with native `json_object` support.

| OpenRouter model ID | Family | JSON-mode reliability | Notes |
|---------------------|--------|-----------------------|-------|
| `openai/gpt-5-mini` | OpenAI | High (native `json_object`) | Recommended default; OpenAI's current small tier |
| `anthropic/claude-haiku-4.5` | Anthropic | Medium (emulated via OpenRouter) | Strong extractor; confirm JSON mode before relying on it |
| `google/gemini-3.5-flash` | Google / Gemini | High | Cheap secondary option |
| `z-ai/glm-5.2` | Z.ai (GLM) | Confirm before relying | Coding/reasoning model with a large context window; validate `json_object` output first |

Model slugs use OpenRouter's `provider/model` format. The list above is a curated
starting set, not a frozen one — confirm the current slug and JSON-mode behavior
against each model's card on the OpenRouter models page.

To configure GLM 5.2 through OpenRouter, pass the `z-ai/glm-5.2` slug and the
OpenRouter key variable:

```sh
elastane db extraction openrouter z-ai/glm-5.2 --api-key-env OPENROUTER_API_KEY
```

This needs no new code. It rides the existing `openrouter` arm and its
OpenAI-compatible endpoint. Elastane passes only the provider and model, so
GLM's reasoning-effort levels are not configurable from here. Z.ai's
first-party `glm-5.2` endpoint is a separate host and is not reachable through
this arm.

Two caveats:

- **Confirm JSON mode.** Extraction requests `json_object` unconditionally and
  strict-parses the response. A model that ignores JSON mode fails loudly with a
  parse error rather than ingesting garbage facts. Pick a model that reliably
  honors `json_object`, and validate it before relying on it.
- **`openrouter` is its own provider.** Extraction and verification spend is
  attributed to `openrouter`, distinct from native `openai`, in usage events and
  traces.

## Ollama (local)

Ollama is a local inference server. It loads open-weight embedding models and
serves them over HTTP on localhost. Elastane runs no inference itself; it
talks to the running server. Two things set it apart from the remote
providers. No text leaves the machine. No vector costs API spend.

| Setting | Value |
|---------|-------|
| Host | Resolved from `OLLAMA_HOST`, default `http://localhost:11434` |
| Authentication | None. The local server is keyless; `--api-key-env` is ignored |
| Default batch size | 128 texts per request |
| Timeout | 120 seconds |

The timeout is higher than the remote providers'. A local server cold-loads
model weights on the first request, and CPU inference of a full batch is slow.

### Setup

Install Ollama and pull the embedding model:

```sh
ollama pull nomic-embed-text
```

Then configure the database. No API key is involved. The CLI still requires
`--api-key-env`, and the Ollama provider ignores its value:

```sh
elastane db embedding mydb --provider ollama --model nomic-embed-text \
    --dimensions 768 --api-key-env OLLAMA_API_KEY
```

Unlike every other provider, `db embedding` for `ollama` contacts the server
at configuration time. The Ollama server must be running. Configuration
validates the tuple end to end:

- The model is pulled (via `/api/tags`, which also supplies the artifact
  digest).
- The model declares the `embedding` capability (via `/api/show`).
- A one-text probe embed returns vectors at the configured `--dimensions`.

The probe is the authoritative width check. It accepts a reduced Matryoshka
width that the model's native embedding length would wrongly reject.

To reach an Ollama server on another host, set `OLLAMA_HOST`. Elastane follows
Ollama's own parsing rules so every client on the machine agrees on the
target. A bare `host` or `host:port` gets an `http://` scheme and the default
port 11434. An explicit `http://` or `https://` scheme switches the default
port to 80 or 443. Any path suffix is dropped.

### Available embedding models

Dimensions are native widths. Confirm the width and context against the model
card at configuration time. The value you set is locked once vectors exist.

| Ollama model | Dimensions | Context | Notes |
|--------------|-----------|---------|-------|
| `nomic-embed-text` | 768 | 8192 native (2048 Ollama default) | Most-pulled; asymmetric prefixes applied automatically |
| `embeddinggemma` | 768 (Matryoshka 128–768) | 2048 | Google, on-device focus; task prompts applied automatically; Gemma license terms |
| `qwen3-embedding:0.6b` | up to 1024 (Matryoshka) | 32K | Strongest sub-1GB multilingual retrieval |
| `bge-m3` | 1024 | 8192 | Open-weight, broad multilingual; also reachable via OpenRouter |
| `all-minilm` | 384 | 512 | Smallest and fastest; outperformed on retrieval by the others |

### Ollama-specific caveats

**Artifact identity is pinned by digest.** A model name is not a stable
identity locally. `ollama pull` can replace the weights behind a name, and the
quantization a name resolves to varies. Elastane records the model's digest at
configuration time. Serve start re-fetches the digest and **hard-fails on a
mismatch** rather than serving vectors from different weights. The error names
the fix: re-run `db embedding` to re-capture the digest, then `db reembed` to
migrate existing vectors.

A changed digest mints a new configuration id. A re-pulled model changes it,
and so does the first digest recorded over a configuration that had none. That
is why re-running `db embedding` and then `db reembed` migrates the affected
nodes. `db reembed` also verifies the artifact digest against the Ollama
server before it embeds, including on `--dry-run`. It fails on a mismatch.
After `db embedding` records a change, follow the migration notice it prints
on stderr.

**Context defaults and `num_ctx`.** Requests always send `truncate: false`.
Input that exceeds the model's context window fails loudly instead of
embedding a silently truncated prefix. Ollama serves some models below their
native context — `nomic-embed-text` defaults to 2,048 tokens against an 8,192
native window. The fix for an overflow error is to raise `num_ctx` on the
Ollama side, not to re-enable truncation. Elastane exposes no `num_ctx` config
surface.

**Asymmetric task prefixes are applied automatically.** The strongest
lightweight models need task prefixes on document-side and query-side text.
`nomic-embed-text` and `embeddinggemma` are asymmetric this way. Elastane
applies the correct prefix for each side from a built-in per-model table. No
operator action is needed, and the prefix is fixed by the locked
(provider, model) tuple. Models not in the table (`bge-m3`,
`qwen3-embedding`, `all-minilm`) are embedded verbatim.

## Choosing a provider

For most users, **OpenAI** is the simplest choice: one API key gives you both
embedding and extraction. If you're already using Anthropic's Claude and want
to minimize vendor dependencies for embeddings, **Voyage AI** is a good
alternative. To reach Gemini or Qwen embedding models without a dedicated
backend for each, use **OpenRouter**. To keep all embedding traffic on the
machine — no data egress, no per-token cost — use **Ollama**, which serves
open-weight models locally.

Key considerations:

- **Dimension size** affects storage and search speed. Smaller dimensions
  (512–1024) are faster; larger dimensions (1536–3072) may improve recall for
  nuanced queries.
- **The embedding model is locked** for a database once it holds vectors:
  changing model/dimensions silently corrupts similarity search until stored
  vectors are rewritten. The supported migration is `db embedding --force` →
  `db reembed` → start the server. See the CLI reference for these commands.
  Do not run `db migrate-metadata` after a change. It would label old-model
  vectors as current. Do not delete the database and re-ingest. That loses
  nodes written through `memory add`.
- **Extraction is configured separately** from embedding. It is backed by
  OpenAI (chat completions for structured JSON output), OpenRouter (the same
  chat path over its OpenAI-compatible endpoint — see
  [OpenRouter extraction](#openrouter-extraction)), or AWS Bedrock (the
  Converse API with forced tool use — see
  [Bedrock extraction](#bedrock-extraction)). It is set per-database with
  `elastane db extraction` — see
  [Configuring extraction](#configuring-extraction) — and is independent of
  your embedding provider choice.

## Configuring extraction

Embedding is fixed for a database when it is created. Extraction is configured
separately and must be set explicitly before any inference runs — until you
configure it, `infer: true` memory adds and summarization are unavailable.

```sh
elastane db extraction openai gpt-4o-mini --api-key-env OPENAI_API_KEY
```

`provider` and `model` are positional; `--api-key-env` names the environment
variable holding the API key. The extraction backends are `openai`,
`openrouter`, and `bedrock`. `openrouter` rides its OpenAI-compatible chat
endpoint and assumes no key env var by default — pass
`--api-key-env OPENROUTER_API_KEY` (see
[OpenRouter extraction](#openrouter-extraction)). `bedrock` authenticates
through the AWS credential chain and ignores `--api-key-env` — see
[Bedrock extraction](#bedrock-extraction).

The command resolves which instance to configure the same way other admin
mutators do — pass `--instance` or `--project` to target a specific instance,
or `--db-dir` as a local escape hatch.

- **Local instances**: the new config is written to the registry and applied at
  the next `elastane serve` start.
- **Remote instances**: the change is hot-swapped into the running server with
  no restart. The server builds the provider against *its own* environment
  first, so the named `--api-key-env` variable must be set where `elastane
  serve` runs, not where you run the command.

If the provider fails to build — an unset key variable in the server's
environment, or an unknown provider — the mutation is rejected and the stored
config and live provider are left unchanged.

## Multiple providers

Embedding and extraction are separate per-database settings. You can embed with
one provider and extract with another, each carrying its own `--api-key-env`.

For example, if you embed with Voyage AI but extract with OpenAI, set
`VOYAGE_API_KEY` for embedding and configure extraction with
`--api-key-env OPENAI_API_KEY`; both variables must be available where they are
used (extraction credentials must be present in the `elastane serve`
environment).
