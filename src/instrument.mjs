import fs from "node:fs";
import path from "node:path";
import * as Sentry from "@sentry/node";

/**
 * Parse a .env file into process.env without overwriting already-defined env vars
 * and without printing any secret values.
 */
function loadEnvFile(filePath) {
  if (!fs.existsSync(filePath)) return;
  const content = fs.readFileSync(filePath, "utf8");
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const eq = line.indexOf("=");
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    if (key && !process.env[key]) {
      process.env[key] = val;
    }
  }
}

const repoRoot = path.resolve(import.meta.dirname, "..");
loadEnvFile(path.join(repoRoot, ".env"));
loadEnvFile(path.join(repoRoot, ".env.local"));

// Local developer fallback for Gemini API key if not set in CI or .env
if (!process.env.GEMINI_API_KEY) {
  const localEnvCandidates = [
    "/mnt/nvme_1tb/D_Data/exultia/prod/.env.local",
    "D:\\exultia\\prod\\.env.local",
  ];
  for (const localProdEnv of localEnvCandidates) {
    if (!fs.existsSync(localProdEnv)) continue;
    const content = fs.readFileSync(localProdEnv, "utf8");
    const match = content.match(/^GEMINI_API_KEY\s*=\s*["']?([^\s"']+)["']?/m);
    if (match?.[1]) {
      process.env.GEMINI_API_KEY = match[1];
      break;
    }
  }
}

function getSecretTokens() {
  return [
    process.env.GEMINI_API_KEY,
    process.env.LOCAL_LLM_API_KEY,
    process.env.EXULTIA_WEBHOOK_SECRET,
    process.env.SENTRY_DSN,
  ].filter((v) => typeof v === "string" && v.length >= 8);
}

function readSpanAttr(attrs, key) {
  const raw = attrs?.[key];
  return raw && typeof raw === "object" && "value" in raw ? raw.value : raw;
}

export function redactSecrets(input) {
  if (typeof input === "string") {
    let out = input;
    for (const secret of getSecretTokens()) {
      if (out.includes(secret)) {
        out = out.split(secret).join("<REDACTED>");
      }
    }
    out = out.replace(/(Bearer\s+)[A-Za-z0-9._\-]{8,}/gi, "$1<REDACTED>");
    return out;
  }
  if (Array.isArray(input)) {
    return input.map(redactSecrets);
  }
  if (input && typeof input === "object") {
    const copy = {};
    for (const [k, v] of Object.entries(input)) {
      copy[k] = redactSecrets(v);
    }
    return copy;
  }
  return input;
}

// Local diagnostic mirror of emitted span ops & token usage so runs verify GenAI spans directly
const spanStats = (globalThis.__CLAWGUARD_SPAN_STATS__ = {
  ops: {},
  genAiChats: [],
  toolSpans: [],
});

const envName = process.env.SENTRY_ENVIRONMENT || "development";
const releaseName = process.env.SENTRY_RELEASE || "clawguard-sentry-tracing@1.0.0";
const sampleRate = envName === "production" ? 0.2 : 1.0;

if (process.env.SENTRY_DSN) {
  Sentry.init({
    dsn: process.env.SENTRY_DSN,
    environment: envName,
    release: releaseName,
    tracesSampleRate: sampleRate,
    enableLogs: true,
    dataCollection: {
      genAI: {
        inputs: true,
        outputs: true,
      },
    },
    beforeSend(event) {
      return redactSecrets(event);
    },
    beforeSendSpan(span) {
      const attrs = span?.attributes || span?.data || {};
      const opName = readSpanAttr(attrs, "gen_ai.operation.name");
      const op =
        readSpanAttr(attrs, "sentry.op") ||
        span?.op ||
        (opName ? `gen_ai.${opName}` : "unknown");
      const desc = span?.name || span?.description;
      spanStats.ops[op] = (spanStats.ops[op] || 0) + 1;
      if (op === "gen_ai.chat" || op === "gen_ai.generate_content") {
        spanStats.genAiChats.push({
          op,
          description: desc,
          model:
            readSpanAttr(attrs, "gen_ai.response.model") ||
            readSpanAttr(attrs, "gen_ai.request.model"),
          inputTokens: readSpanAttr(attrs, "gen_ai.usage.input_tokens") ?? null,
          outputTokens: readSpanAttr(attrs, "gen_ai.usage.output_tokens") ?? null,
          cachedTokens: readSpanAttr(attrs, "gen_ai.usage.cache_read.input_tokens") ?? null,
        });
      }
      if (op === "gen_ai.execute_tool") {
        spanStats.toolSpans.push({
          description: desc,
          tool: readSpanAttr(attrs, "gen_ai.tool.name"),
          status: span.status,
          errorType: readSpanAttr(attrs, "error.type") || null,
        });
      }
      if (span.data) {
        span.data = redactSecrets(span.data);
      }
      if (span.attributes) {
        span.attributes = redactSecrets(span.attributes);
      }
      return span;
    },
  });
}

export { Sentry, spanStats, envName, releaseName, sampleRate };
