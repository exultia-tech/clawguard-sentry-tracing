import { Sentry, redactSecrets } from "./instrument.mjs";

const DEFAULT_LOCAL_CANDIDATES = [
  "http://127.0.0.1:11434/v1",
  "http://172.30.10.1:8080/v1",
  "http://127.0.0.1:8080/v1",
];

function normalizeBaseUrl(url) {
  const trimmed = String(url || "").trim().replace(/\/+$/, "");
  if (!trimmed) return "";
  if (/\/v1(?:beta)?$/i.test(trimmed)) return trimmed;
  return `${trimmed}/v1`;
}

function runWithoutTracing(fn) {
  if (typeof Sentry.suppressTracing === "function") {
    return Sentry.suppressTracing(fn);
  }
  return fn();
}

export async function probeGemini({ apiKey, model = "gemini-3.5-flash" }) {
  const url = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${encodeURIComponent(apiKey)}`;
  try {
    const res = await runWithoutTracing(() =>
      fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          contents: [{ parts: [{ text: "OK" }] }],
          generationConfig: { maxOutputTokens: 2 },
        }),
        signal: AbortSignal.timeout(12_000),
      }),
    );

    if (res.ok) {
      return { ok: true, status: res.status, reason: "Gemini preflight HTTP 200" };
    }

    const rawBody = await res.text();
    let msg = rawBody;
    try {
      const parsed = JSON.parse(rawBody);
      msg = parsed?.error?.message || rawBody;
    } catch {
      // keep raw body snippet
    }
    const cleanMsg = redactSecrets(String(msg)).replace(/\s+/g, " ").trim().slice(0, 180);
    return { ok: false, status: res.status, reason: `Gemini HTTP ${res.status}: ${cleanMsg}` };
  } catch (err) {
    const cleanErr = redactSecrets(err instanceof Error ? err.message : String(err)).slice(0, 180);
    return { ok: false, status: 0, reason: `Gemini preflight error: ${cleanErr}` };
  }
}

export async function discoverLocalLlm(notePrefix = "") {
  const explicitUrl = normalizeBaseUrl(process.env.LOCAL_LLM_BASE_URL);
  const candidates = explicitUrl ? [explicitUrl] : DEFAULT_LOCAL_CANDIDATES;
  const apiKey = (process.env.LOCAL_LLM_API_KEY || "").trim() || null;
  const errors = [];

  for (const baseUrl of candidates) {
    const headers = { Accept: "application/json" };
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

    try {
      const res = await runWithoutTracing(() =>
        fetch(`${baseUrl}/models`, {
          method: "GET",
          headers,
          signal: AbortSignal.timeout(5_000),
        }),
      );
      if (!res.ok) {
        errors.push(`${baseUrl}/models -> HTTP ${res.status}`);
        continue;
      }

      const json = await res.json();
      const envModel = (process.env.LOCAL_LLM_MODEL || "").trim();
      const clawguardModel = (process.env.CLAWGUARD_MODEL || "").trim();
      const nonGeminiModel =
        clawguardModel && !/^gemini-/i.test(clawguardModel) ? clawguardModel : "";
      const discoveredModel =
        json?.data?.[0]?.id || json?.models?.[0]?.name || json?.models?.[0]?.model || "";
      const model = envModel || nonGeminiModel || discoveredModel;
      if (!model) {
        errors.push(`${baseUrl}/models -> no model listed`);
        continue;
      }

      const note = notePrefix
        ? `${notePrefix}; using local LLM at ${baseUrl} (${model})`
        : `Discovered local LLM at ${baseUrl} (${model})`;
      return { provider: "local", baseUrl, model, apiKey, note };
    } catch (err) {
      errors.push(`${baseUrl}/models -> ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  throw new Error(
    `No reachable OpenAI-compatible local LLM found. Probed: ${errors.join("; ")}`,
  );
}

export async function resolveLlmBackend({ forceLocal = false } = {}) {
  const requested = (process.env.CLAWGUARD_PROVIDER || "auto").trim().toLowerCase();
  const geminiModel = (process.env.CLAWGUARD_MODEL || "gemini-3.5-flash").trim();
  const geminiKey = (process.env.GEMINI_API_KEY || "").trim();

  if (forceLocal || requested === "local" || (requested === "auto" && process.env.LOCAL_LLM_BASE_URL)) {
    const reason = forceLocal
      ? "Forced local failover"
      : requested === "local"
        ? "CLAWGUARD_PROVIDER=local"
        : "LOCAL_LLM_BASE_URL configured";
    return discoverLocalLlm(reason);
  }

  if (requested === "gemini") {
    if (!geminiKey) {
      throw new Error("CLAWGUARD_PROVIDER=gemini but GEMINI_API_KEY is missing.");
    }
    return {
      provider: "gemini",
      model: geminiModel,
      apiKey: geminiKey,
      note: "Explicit gemini provider",
    };
  }

  if (geminiKey) {
    const probe = await probeGemini({ apiKey: geminiKey, model: geminiModel });
    if (probe.ok) {
      return {
        provider: "gemini",
        model: geminiModel,
        apiKey: geminiKey,
        note: probe.reason,
      };
    }
    console.error(`[ClawGuard LLM] Outsourcing to local LLM (${probe.reason})`);
    return discoverLocalLlm(probe.reason);
  }

  const reason = "GEMINI_API_KEY unset";
  console.error(`[ClawGuard LLM] Outsourcing to local LLM (${reason})`);
  return discoverLocalLlm(reason);
}

export function createInstrumentedOpenAiClient({ baseUrl, apiKey, timeoutMs = 300_000 }) {
  const normalized = normalizeBaseUrl(baseUrl);

  async function postChatCompletion(params) {
    const headers = { "Content-Type": "application/json" };
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

    const res = await fetch(`${normalized}/chat/completions`, {
      method: "POST",
      headers,
      body: JSON.stringify(params),
      signal: AbortSignal.timeout(timeoutMs),
    });

    if (!res.ok) {
      const text = await res.text();
      if (
        res.status === 400 &&
        "parallel_tool_calls" in params &&
        /parallel_tool_calls/i.test(text)
      ) {
        const { parallel_tool_calls: _ignored, ...withoutParallel } = params;
        return postChatCompletion(withoutParallel);
      }
      if (res.status === 400 && "stop" in params && /stop/i.test(text)) {
        const { stop: _ignored, ...withoutStop } = params;
        return postChatCompletion(withoutStop);
      }
      if (
        res.status === 400 &&
        params.tool_choice &&
        typeof params.tool_choice === "object" &&
        /tool_choice/i.test(text)
      ) {
        return postChatCompletion({ ...params, tool_choice: "required" });
      }
      if (
        res.status === 400 &&
        params.tool_choice === "required" &&
        /tool_choice/i.test(text)
      ) {
        return postChatCompletion({ ...params, tool_choice: "auto" });
      }
      if (
        res.status === 400 &&
        params.tool_choice === "none" &&
        /tool_choice/i.test(text)
      ) {
        const { tools: _ignoredTools, tool_choice: _ignoredChoice, ...withoutTools } = params;
        return postChatCompletion(withoutTools);
      }
      const err = new Error(
        `Local LLM HTTP ${res.status} from ${normalized}/chat/completions: ${redactSecrets(text).slice(0, 400)}`,
      );
      err.status = res.status;
      throw err;
    }

    return res.json();
  }

  const rawClient = {
    chat: {
      completions: {
        create(params) {
          return postChatCompletion(params);
        },
      },
    },
  };

  if (typeof Sentry.instrumentOpenAiClient === "function") {
    return Sentry.instrumentOpenAiClient(rawClient, {
      recordInputs: true,
      recordOutputs: true,
    });
  }
  return rawClient;
}
