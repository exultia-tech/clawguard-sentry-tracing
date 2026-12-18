import fs from "node:fs";
import path from "node:path";
import { Sentry, spanStats, envName, releaseName, sampleRate } from "./instrument.mjs";
import { createTargetServer } from "./target-server.mjs";
import { runClawGuardIncident } from "./agent.mjs";

function parseArgs(argv) {
  const args = { mode: "compare", tag: String(Math.floor(Date.now() / 1000)) };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--mode" && argv[i + 1]) args.mode = argv[++i];
    else if (a === "--tag" && argv[i + 1]) args.tag = argv[++i];
  }
  return args;
}

function formatComparison(baseline, optimized) {
  const pct = (b, o) => (b > 0 ? `${(((b - o) / b) * 100).toFixed(1)}%` : "N/A");
  return {
    generatedAt: new Date().toISOString(),
    environment: envName,
    release: releaseName,
    tracesSampleRate: sampleRate,
    baseline,
    optimized,
    improvements: {
      totalTokensSaved: baseline.totalTokens - optimized.totalTokens,
      totalTokensReduction: pct(baseline.totalTokens, optimized.totalTokens),
      inputTokensReduction: pct(baseline.inputTokens, optimized.inputTokens),
      durationReduction: pct(baseline.durationMs, optimized.durationMs),
      llmCallsReduction: pct(baseline.llmCalls, optimized.llmCalls),
      toolCallsReduction: pct(baseline.toolCalls, optimized.toolCalls),
      toolOutputBytesReduction: pct(baseline.toolOutputBytes, optimized.toolOutputBytes),
      toolErrorsFixed: `${baseline.toolErrors} -> ${optimized.toolErrors}`,
      estimatedCostReduction: pct(baseline.estimatedCostUsd, optimized.estimatedCostUsd),
    },
    sentrySpanDiagnostics: {
      opCounts: spanStats.ops,
      genAiChatSpanCount: spanStats.genAiChats.length,
      toolSpanCount: spanStats.toolSpans.length,
      sampleGenAiChat: spanStats.genAiChats[0] || null,
    },
  };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const repoRoot = path.resolve(import.meta.dirname, "..");
  const reportsDir = path.join(repoRoot, "reports");
  fs.mkdirSync(reportsDir, { recursive: true });

  const targetServer = createTargetServer();
  const targetBaseUrl = await targetServer.start();

  try {
    if (args.mode === "baseline" || args.mode === "optimized") {
      const res = await runClawGuardIncident({
        mode: args.mode,
        targetServer,
        targetBaseUrl,
        runTag: args.tag,
        reportsDir,
      });
      await Sentry.flush(10000);
      console.log(
        JSON.stringify(
          {
            run: res,
            sentrySpanDiagnostics: {
              opCounts: spanStats.ops,
              genAiChatSpanCount: spanStats.genAiChats.length,
              toolSpanCount: spanStats.toolSpans.length,
              sampleGenAiChat: spanStats.genAiChats[0] || null,
            },
          },
          null,
          2,
        ),
      );
      return;
    }

    if (args.mode === "compare") {
      const baseline = await runClawGuardIncident({
        mode: "baseline",
        targetServer,
        targetBaseUrl,
        runTag: args.tag,
        reportsDir,
      });
      const optimized = await runClawGuardIncident({
        mode: "optimized",
        targetServer,
        targetBaseUrl,
        runTag: args.tag,
        reportsDir,
      });
      await Sentry.flush(10000);

      const summary = formatComparison(baseline, optimized);
      const outPath = path.join(reportsDir, "compare-summary.json");
      fs.writeFileSync(outPath, JSON.stringify(summary, null, 2));
      console.log(JSON.stringify(summary, null, 2));
      return;
    }

    throw new Error(`Unsupported --mode "${args.mode}". Use baseline, optimized, or compare.`);
  } finally {
    await targetServer.close();
  }
}

main().catch(async (err) => {
  Sentry.captureException(err);
  await Sentry.flush(5000);
  console.error(err);
  process.exit(1);
});
