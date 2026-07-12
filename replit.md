# SentinelX

AI agent security orchestrator that sits between users, autonomous agents, and enterprise tools. Evaluates every incoming request through a 5-stage pipeline and returns a security decision: `ALLOW`, `SANITIZE`, `BLOCK`, or `REQUIRE_HUMAN_APPROVAL`.

## How to run

The project uses **Mastra's built-in server** (`mastra dev`) instead of a raw Express server.

```
PORT=5000 npx mastra dev --dir src/mastra
```

The workflow "Start application" runs this automatically. The app is available on port 5000.

- **Dashboard UI**: `/`
- **Demo UI**: `/demo`
- **Mastra Studio**: automatically served alongside the API at `/`
- **API base**: `/api` (Mastra built-in agent endpoints)
- **Custom routes**: `/v1/execute`, `/v1/alerts`, `/v1/audit`, `/v1/traces`, `/v1/metrics`, `/v1/approval/respond`, `/v1/sessions/:id/behavior`, `/healthz`, `/readyz`

## Entry point

`src/mastra/index.ts` — exports the `Mastra` instance with all 5 agents registered and all custom API routes defined in the `server.apiRoutes` config (Hono handlers).

The original Express server (`src/index.ts`) is superseded by this file; all route logic has been migrated to Hono.

## Environment variables

| Variable | Required | Description |
|---|---|---|
| `FEATHERLESS_API_KEY` | Yes | LLM provider API key |
| `FEATHERLESS_MODEL` | No | Model name (default: `Qwen/Qwen2.5-7B-Instruct`) |
| `QDRANT_URL` | No | Qdrant vector DB URL (falls back to in-memory) |
| `QDRANT_API_KEY` | No | Qdrant API key |
| `REDIS_URL` | No | Redis for rate limiting (in-memory fallback) |
| `ENKRYPT_API_KEY` | No | Enkrypt AI guardrails (local fallback) |
| `SENTINELX_API_KEY` | No | API key guard for all routes (disabled if unset) |

## Stack

- **Mastra** — agent framework + dev server (Hono-based)
- **Featherless AI** — LLM provider (OpenAI-compatible)
- **Qdrant** — vector store for attack signatures and trust profiles
- **TypeScript / tsx**

## User preferences

- Use Mastra (`mastra dev`) for running and deploying the server — do not revert to the raw Express entry point.
