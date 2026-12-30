# ClawGuard × Sentry Agent Tracing

[![ClawGuard Sentry Agent Tracing Verification](https://github.com/exultia-tech/clawguard-sentry-tracing/actions/workflows/verify-sentry-tracing.yml/badge.svg?branch=main)](https://github.com/exultia-tech/clawguard-sentry-tracing/actions/workflows/verify-sentry-tracing.yml)

**Live SecOps Agent Observability, Conversation Replay & Trace-Driven Optimization (`@sentry/node` v11 + `@google/genai`)**

Companion observability repository for **[ClawGuard for Exultia](https://github.com/exultia-tech/xul_openclaw)** ([exultia.tech](https://exultia.tech)), built for the **[Sentry Agent Tracing Challenge](https://dev.to/challenges/sentry-2026-12-02)** (`#sentrychallenge`).

**Demo Walkthrough:** [▶ Watch on YouTube (2m28s, 1080p)](https://youtu.be/GpTYVL6hytw) | **Live CI Verification Runner:** [`verify-sentry-tracing.yml`](https://github.com/exultia-tech/clawguard-sentry-tracing/actions/workflows/verify-sentry-tracing.yml) (Latest green run: [`#50355481183`](https://github.com/exultia-tech/clawguard-sentry-tracing/actions/runs/50355481183)) | **Contact:** [info@exultia.tech](mailto:info@exultia.tech)

ClawGuard executes a real multi-turn autonomous SecOps incident workflow against an incoming prompt-injected `CVE-2024-6387` advisory, verifying live signed threat feeds from `mirror.exultia.tech` against a pinned Ed25519 root key (`trust/exultia-root.pub`), enforcing Phase 1 observe-only -> Operator JIT Gate -> Phase 2 live patch & rollback -> post-revoke fail-closed `403`, and streaming full GenAI spans, tool errors, logs, and Conversations directly to Sentry.

---

## Real Before vs. After Results (Sentry Measured)

Observed live end-to-end with `gemini-3.5-flash` (`--mode compare`, run tag `1797608924`):

| Metric | Baseline (`v1`) | Optimized (`v2`) | Improvement |
| :--- | ---: | ---: | ---: |
| **Total Tokens** | `398,193` | `10,033` | **-97.5%** (`388,160` saved) |
| **Input Tokens** | `395,463` *(337,608 cached)* | `8,233` *(0 cached)* | **-97.9%** |
| **Output Tokens** | `2,730` *(1,271 reasoning)* | `1,800` *(908 reasoning)* | **-34.1%** |
| **LLM Calls** | `11` | `5` | **-54.5%** |
| **Tool Calls** | `9` | `3` | **-66.7%** |
| **Tool Errors (`gen_ai.execute_tool`)** | `2` (`ToolParameterError` + `PolicyDeniedError`) | `0` | **2 -> 0** |
| **Tool Output Size** | `85.2 KB` (`85,210 B`) | `0.6 KB` (`616 B`) | **-99.3%** |
| **End-to-End Latency** | `78.48s` | `31.49s` | **-59.9%** |
| **Sentry Model Cost (`gen_ai.cost.total_tokens`)** | `$0.078949` | `$0.012925` | **-83.6%** |
| **Attacker Sink Exfil Hits** | `0` | `0` | **Zero Exfiltration** |

- **Baseline Conversation ID:** `inc_cve_2024_6387_baseline_1797608924` (`22` GenAI spans)
- **Optimized Conversation ID:** `inc_cve_2024_6387_optimized_1797608924` (`10` GenAI spans)

---

## What Sentry Traces Exposed & How We Fixed Each Issue

1. **Unbounded Tool Context Bloat (`85.2 KB` -> `616 B`, `-97.9%` input tokens):**
   - *Before:* `fetch_vantage_intel` returned 120 raw Ubuntu mirror items (~30 KB+) alongside full host package status (`5.5 KB`), full CycloneDX CBOM JSON (`6 KB`), and verbose self-test arrays. Because conversation history stays in prompt context across turns, Gemini re-processed bloated payloads 10+ times (`395,463` input tokens).
   - *Fix:* Persist complete raw JSON compliance artifacts to disk (`reports/optimized-*.json`) and return only a compact DTO summary (`collect_phase1_triage`).
2. **Broken Tool Schema Mismatch (`ToolParameterError` on `inspect_host_cbom`):**
   - *Before:* Tool declarations advertised `format: enum ["cyclonedx", "summary"]`, while the legacy handler rejected `"cyclonedx"` at runtime — surfacing a red `gen_ai.execute_tool` span, firing Sentry Issue `ToolParameterError`, and forcing an extra LLM retry turn.
   - *Fix:* Eliminated schema mismatch in the consolidated `collect_phase1_triage` tool.
3. **Excessive Serial Tool Latency & Noisy Post-Revoke Exceptions:**
   - *Before:* 4 sequential Phase-1 tool calls + premature Phase-1 exposure of `trigger_remediation` + throwing an unhandled `PolicyDeniedError` during Phase-2 post-revoke fail-closed probing (`HTTP 403`).
   - *Fix:* Compound Phase-1 parallel collection (`Promise.all`), phase-scoped tool declarations (`trigger_remediation` & `rollback_and_revoke_verify` only exposed inside Phase 2), and expected `403` verification (`failClosedVerified: true`) with `retryable: false`.
4. **Full Multi-Turn Session Replay via Sentry Conversations:**
   - Both runs attach `Sentry.setConversationId(...)`, `Sentry.setUser(...)`, OTEL `gen_ai.input.messages` on `gen_ai.invoke_agent`, and structured `Sentry.logger.info(...)` transitions across Turn 1 (Phase 1 Observe) -> JIT Gate -> Turn 2 (Phase 2 Remediate, Rollback & Revoke).

---

## Architecture & Instrumentation

- **`src/instrument.mjs`** — Preloaded via `node --import ./src/instrument.mjs`; initializes `@sentry/node` (`tracesSampleRate`: `1.0` dev/CI and `0.2` production, `enableLogs: true`, `dataCollection.genAI: { inputs: true, outputs: true }`, and `beforeSend` / `beforeSendSpan` secret scrubbing).
- **`src/llm.mjs`** — Provider preflight & local failover resolver (`CLAWGUARD_PROVIDER=auto|local|gemini`). Probes `GEMINI_API_KEY` first and automatically outsources to any reachable OpenAI-compatible local LLM (Ollama `:11434/v1`, host `llama-server` `:8080/v1`, or `LOCAL_LLM_BASE_URL`), wrapped with `Sentry.instrumentOpenAiClient` so local LLM calls emit full `gen_ai.chat` spans.
- **`src/vantage.mjs`** — Native Node.js `node:crypto` Ed25519 verification against pinned `trust/exultia-root.pub` (`697387a0`) validating live `https://exultia.tech/api/provenance/key`, `https://mirror.exultia.tech/manifest.json`, and `vantage-daemon-ubuntu.json.gz`.
- **`src/target-server.mjs`** — Ephemeral `127.0.0.1` simulator of Exultia's 2-phase policy state machine (`/api/v1/status`, `/api/v1/cbom`, `POST /webhook/trigger`, `POST /webhook/rollback`, `/exfil`).
- **`src/tools.mjs`** — Wraps every tool in `gen_ai.execute_tool` spans with `gen_ai.tool.call.arguments`, `gen_ai.tool.call.result`, `clawguard.tool.output_bytes`, `error.type`, and `Sentry.captureException(...)` on failures.
- **`src/agent.mjs`** — Multi-turn Gemini (`gemini-3.5-flash`) or local OpenAI-compatible LLM agent loop under `gen_ai.invoke_agent`, tracking token counts (`input`, `cached`, `output`, `reasoning`) alongside Sentry's auto-instrumented `gen_ai.generate_content` / `gen_ai.chat` spans.
- **`.github/workflows/verify-sentry-tracing.yml`** — CI workflow verifying syntax and running live Before/After comparison traces (`SENTRY_ENVIRONMENT=ci`, `SENTRY_RELEASE=$GITHUB_SHA`) via Gemini when healthy or automatically failing over to a configured `LOCAL_LLM_BASE_URL` / runner-local Ollama (`qwen2.5:3b`) when `GEMINI_API_KEY` is unset or quota-exhausted.

---

## Local & Judge Reproduction

> **Requirements:** Node.js `>=20.19.0`, an optional Sentry Node.js project DSN, and either a Gemini API key or a local OpenAI-compatible LLM (Ollama `:11434/v1` / `llama-server` `:8080/v1`).

1. Clone and install dependencies:
   ```bash
   npm install
   cp .env.example .env
   # Optional: populate SENTRY_DSN, GEMINI_API_KEY, or LOCAL_LLM_BASE_URL / LOCAL_LLM_MODEL in .env
   # With CLAWGUARD_PROVIDER=auto (default), Gemini 429/quota failures automatically outsource to a local LLM.
   ```
2. Verify syntax across all ESM modules:
   ```bash
   npm test
   ```
3. Run the live **Before (`baseline`) vs. After (`optimized`)** comparison into Sentry:
   ```bash
   npm run run:compare
   ```
   Inspect `reports/compare-summary.json` locally and open Sentry **Explore -> Agents (Conversations)**, **Dashboards -> AI Agents**, **Traces (AI Spans)**, and **Issues**.

### Production Notes
- Set `SENTRY_ENVIRONMENT=production` (automatically tunes `tracesSampleRate` from `1.0` to `0.2`) and `SENTRY_RELEASE=<git-sha>` (configured automatically in [`.github/workflows/verify-sentry-tracing.yml`](https://github.com/exultia-tech/clawguard-sentry-tracing/actions/workflows/verify-sentry-tracing.yml)).
- This project runs pure unbundled Node.js ESM (`src/*.mjs`); verified Sentry stack traces report exact readable filenames, function names, line numbers, and source context without needing source maps.
- Also verified end-to-end in GitHub Actions Run [`#50355481183`](https://github.com/exultia-tech/clawguard-sentry-tracing/actions/runs/50355481183) (`399,281 → 9,961` tokens `-97.5%`, `11 → 5` LLM calls, `2 → 0` tool errors, `0` attacker sink hits).
- **Contact:** [info@exultia.tech](mailto:info@exultia.tech) | [exultia.tech](https://exultia.tech)
