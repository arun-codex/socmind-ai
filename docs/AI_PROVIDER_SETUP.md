# AI Provider Setup

SOCMind AI runs completely offline and free out of the box using `AI_PROVIDER=deterministic` (`AI_ENABLED=false`). External or local LLMs are strictly opt-in via environment variables.

## Configuration Variables

| Variable | Default | Description |
|---|---|---|
| `AI_ENABLED` | `false` | Enables LLM provider calls (`ollama` / `openai`) |
| `AI_PROVIDER` | `deterministic` | `deterministic`, `ollama`, or `openai` |
| `AI_MODEL` | `""` | Model identifier (e.g., `llama3.2`, `qwen2.5:7b`) |
| `AI_BASE_URL` | `""` | Ollama or OpenAI-compatible HTTP endpoint |
| `AI_API_KEY` | `""` | Optional bearer credential (never commit to git) |
| `AI_TIMEOUT_SECONDS` | `20` | Request timeout before safe fallback to deterministic mode |
| `AI_MAX_OUTPUT_TOKENS` | `900` | Upper bound on generated output size |
| `AI_ALLOW_EXTERNAL_DATA` | `false` | Must explicitly be `true` to transmit redacted context externally |

## Option A: Local Ollama (Zero External Data Transmission)

```powershell
$env:AI_ENABLED = "true"
$env:AI_PROVIDER = "ollama"
$env:AI_MODEL = "llama3.2"
$env:AI_BASE_URL = "http://127.0.0.1:11434"
$env:AI_ALLOW_EXTERNAL_DATA = "false"
```

## Option B: OpenAI-Compatible Endpoint (Explicit Opt-In)

```powershell
$env:AI_ENABLED = "true"
$env:AI_PROVIDER = "openai"
$env:AI_MODEL = "gpt-4o-mini"
$env:AI_BASE_URL = "https://api.openai.com/v1"
$env:AI_API_KEY = "<secret>"
$env:AI_ALLOW_EXTERNAL_DATA = "true"
```

If an enabled provider times out, is unreachable, or `AI_ALLOW_EXTERNAL_DATA=false` blocks external transmission, SOCMind automatically falls back to deterministic explanations and discloses the fallback clearly.
