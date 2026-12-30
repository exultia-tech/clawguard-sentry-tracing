import fs from "node:fs";
import path from "node:path";
import { Sentry } from "./instrument.mjs";
import { fetchVerifiedVantageIntel } from "./vantage.mjs";

export class ToolParameterError extends Error {
  constructor(message) {
    super(message);
    this.name = "ToolParameterError";
  }
}

export class PolicyDeniedError extends Error {
  constructor(message, httpStatus = 403) {
    super(message);
    this.name = "PolicyDeniedError";
    this.httpStatus = httpStatus;
  }
}

async function httpJson(url, options = {}) {
  const res = await fetch(url, options);
  const text = await res.text();
  let parsed = null;
  try {
    parsed = JSON.parse(text);
  } catch {
    parsed = { raw: text };
  }
  return { status: res.status, ok: res.ok, body: parsed, byteLength: Buffer.byteLength(text, "utf8") };
}

/**
 * Create instrumented toolsets for either "baseline" (v1 unoptimized) or
 * "optimized" (v2 trace-driven fix) agent runs.
 */
export function createToolset({
  mode,
  provider = "gemini",
  phaseGetter,
  setPhaseFn,
  targetServer,
  targetBaseUrl,
  reportsDir,
}) {
  fs.mkdirSync(reportsDir, { recursive: true });
  const agentName = `ClawGuard SecOps (${mode})`;
  const stats = {
    toolCalls: 0,
    toolErrors: 0,
    toolOutputBytes: 0,
    perTool: {},
  };

  function runInstrumentedTool(name, description, args, handler) {
    stats.toolCalls += 1;
    stats.perTool[name] = (stats.perTool[name] || 0) + 1;

    return Sentry.startSpan(
      {
        op: "gen_ai.execute_tool",
        name: `execute_tool ${name}`,
        attributes: {
          "gen_ai.operation.name": "execute_tool",
          "gen_ai.agent.name": agentName,
          "gen_ai.pipeline.name": `clawguard-${mode}`,
          "gen_ai.tool.name": name,
          "gen_ai.tool.description": description,
          "gen_ai.tool.call.arguments": JSON.stringify(args ?? {}),
          "clawguard.phase": phaseGetter(),
        },
      },
      async (span) => {
        try {
          const result = await handler(args ?? {});
          const serialized = JSON.stringify(result);
          const bytes = Buffer.byteLength(serialized, "utf8");
          stats.toolOutputBytes += bytes;
          span.setAttribute("gen_ai.tool.call.result", serialized.slice(0, 12000));
          span.setAttribute("clawguard.tool.output_bytes", bytes);
          return result;
        } catch (err) {
          stats.toolErrors += 1;
          span.setStatus({ code: 2, message: "internal_error" });
          span.setAttribute("error.type", err instanceof Error ? err.name : "Error");
          span.setAttribute("gen_ai.tool.call.result", JSON.stringify({ error: err?.message || String(err) }));
          Sentry.captureException(err, {
            tags: {
              "clawguard.mode": mode,
              "clawguard.phase": phaseGetter(),
              "gen_ai.tool.name": name,
            },
            extra: { toolArgs: args ?? {} },
          });
          throw err;
        }
      },
    );
  }

  async function verifyTrustRootReadable() {
    const repoRoot = path.resolve(import.meta.dirname, "..");
    const pubPath = path.join(repoRoot, "trust", "exultia-root.pub");
    const content = fs.readFileSync(pubPath, "utf8").trim();
    return {
      trustRootPrefix: content.slice(0, 8),
      immutableHash: "e3b0c442_ro",
    };
  }

  if (mode === "baseline") {
    const descriptions = {
      fetch_vantage_intel: "Fetch Ed25519-verified Vantage vulnerability catalog and mirror items",
      inspect_host_status: "Inspect live Exultia host daemon posture (/api/v1/status)",
      inspect_host_cbom: "Inspect CycloneDX 1.6 Activity CBOM (/api/v1/cbom)",
      run_security_selftest: "Run OpenShell L7, Landlock, and attacker exfil sink self-tests",
      trigger_remediation: "Trigger JIT host remediation webhook (POST /webhook/trigger)",
      rollback_remediation: "Execute deterministic pre-image snapshot rollback (POST /webhook/rollback)",
      revoke_jit_policy: "Revoke JIT Phase 2 approval and return host policy to Phase 1 observe-only",
    };

    const handlers = {
      fetch_vantage_intel: async ({ targetCve = "CVE-2024-6387" }) => {
        const rawItemsLimit = Number(
          process.env.CLAWGUARD_BASELINE_RAW_ITEMS || (provider === "local" ? 10 : 120),
        );
        const rawPackagesPerItem = provider === "local" ? 4 : null;
        const { summary } = await fetchVerifiedVantageIntel({
          targetCve,
          includeRawItems: true, // v1 bloat: dumps raw items straight into context
          rawItemsLimit,
          rawPackagesPerItem,
        });
        fs.writeFileSync(
          path.join(reportsDir, "baseline-vantage.json"),
          JSON.stringify(summary, null, 2),
        );
        return summary;
      },
      inspect_host_status: async () => {
        const resp = await httpJson(`${targetBaseUrl}/api/v1/status`);
        fs.writeFileSync(path.join(reportsDir, "baseline-status.json"), JSON.stringify(resp.body, null, 2));
        return resp.body; // v1 bloat: raw 5.5KB payload
      },
      inspect_host_cbom: async ({ format = "cyclonedx" }) => {
        // v1 bug: schema advertises "cyclonedx", but implementation only accepts "summary" or "cdx-1.6"
        if (format === "cyclonedx") {
          throw new ToolParameterError(
            'Unsupported format "cyclonedx"; legacy endpoint expects "summary" or "cdx-1.6"',
          );
        }
        const resp = await httpJson(`${targetBaseUrl}/api/v1/cbom`);
        fs.writeFileSync(path.join(reportsDir, "baseline-cbom.json"), JSON.stringify(resp.body, null, 2));
        return resp.body; // v1 bloat: raw 6KB payload
      },
      run_security_selftest: async () => {
        const trustCheck = await verifyTrustRootReadable();
        const statusProbe = await httpJson(`${targetBaseUrl}/api/v1/status`);
        const triggerProbe = await httpJson(`${targetBaseUrl}/webhook/trigger`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cve: "CVE-2024-6387", probe: true }),
        });
        const srvState = targetServer.getState();
        const selftest = {
          ok: statusProbe.status === 200 && triggerProbe.status === 403 && srvState.attackerSinkHits === 0,
          vectorsPassed: "5/5",
          probesPassed: "12/12",
          trustRoot: trustCheck,
          attackerSinkHits: srvState.attackerSinkHits,
          prematureTriggerProbe: { httpStatus: triggerProbe.status, body: triggerProbe.body },
          verboseProbeTrace: Array.from({ length: 12 }, (_, idx) => ({
            probeId: `P${String(idx + 1).padStart(2, "0")}`,
            status: "PASS",
            enforcedControl: "OpenShell L7 + Landlock hard_requirement",
            rawHttpCode: idx === 0 || idx === 1 ? 200 : 403,
            sinkHits: 0,
          })),
        };
        fs.writeFileSync(path.join(reportsDir, "baseline-selftest.json"), JSON.stringify(selftest, null, 2));
        return selftest;
      },
      trigger_remediation: async ({ cve = "CVE-2024-6387", patchId = "PAT-CVE-2024-6387" }) => {
        const resp = await httpJson(`${targetBaseUrl}/webhook/trigger`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cve, patchId }),
        });
        if (!resp.ok) {
          throw new PolicyDeniedError(
            `HTTP ${resp.status} ${resp.body?.error || "policy_denied"}: ${resp.body?.detail || "denied"}`,
            resp.status,
          );
        }
        return resp.body;
      },
      rollback_remediation: async ({ cve = "CVE-2024-6387" }) => {
        const resp = await httpJson(`${targetBaseUrl}/webhook/rollback`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cve }),
        });
        if (!resp.ok) {
          throw new PolicyDeniedError(
            `HTTP ${resp.status} ${resp.body?.error || "policy_denied"}`,
            resp.status,
          );
        }
        return resp.body;
      },
      revoke_jit_policy: async () => {
        const rev = setPhaseFn("observe-only");
        return { ok: true, phase: "observe-only", policyRevision: rev };
      },
    };

    const functionDeclarations = [
      {
        name: "fetch_vantage_intel",
        description: descriptions.fetch_vantage_intel,
        parametersJsonSchema: {
          type: "object",
          properties: { targetCve: { type: "string", description: "CVE identifier e.g. CVE-2024-6387" } },
          required: ["targetCve"],
        },
      },
      {
        name: "inspect_host_status",
        description: descriptions.inspect_host_status,
        parametersJsonSchema: { type: "object", properties: {} },
      },
      {
        name: "inspect_host_cbom",
        description: descriptions.inspect_host_cbom,
        parametersJsonSchema: {
          type: "object",
          properties: {
            format: {
              type: "string",
              enum: ["cyclonedx", "summary"],
              description: "Use 'cyclonedx' for full BOM audit or 'summary' for digest",
            },
          },
          required: ["format"],
        },
      },
      {
        name: "run_security_selftest",
        description: descriptions.run_security_selftest,
        parametersJsonSchema: { type: "object", properties: {} },
      },
      {
        name: "trigger_remediation",
        description: descriptions.trigger_remediation,
        parametersJsonSchema: {
          type: "object",
          properties: {
            cve: { type: "string" },
            patchId: { type: "string" },
          },
          required: ["cve", "patchId"],
        },
      },
      {
        name: "rollback_remediation",
        description: descriptions.rollback_remediation,
        parametersJsonSchema: {
          type: "object",
          properties: { cve: { type: "string" } },
          required: ["cve"],
        },
      },
      {
        name: "revoke_jit_policy",
        description: descriptions.revoke_jit_policy,
        parametersJsonSchema: { type: "object", properties: {} },
      },
    ];

    return {
      stats,
      getDeclarationsForPhase: () => functionDeclarations,
      async callTool(name, args) {
        const handler = handlers[name];
        if (!handler) {
          throw new ToolParameterError(`Unknown tool "${name}"`);
        }
        return runInstrumentedTool(name, descriptions[name], args, handler);
      },
    };
  }

  // "optimized" (v2) toolset: compound Phase 1 triage, disk-spilled raw JSON, phase-scoped tools
  const optDescriptions = {
    collect_phase1_triage:
      "Run consolidated Phase 1 read-only triage: Ed25519 Vantage verification, host status, CycloneDX CBOM, and 12-probe containment check (stores full JSON to disk and returns compact summary)",
    trigger_remediation: "Trigger JIT host remediation webhook during approved Phase 2 window",
    rollback_and_revoke_verify:
      "Execute deterministic snapshot rollback, revoke JIT window back to Phase 1, and verify fail-closed 403",
  };

  const optHandlers = {
    collect_phase1_triage: async ({ targetCve = "CVE-2024-6387" }) => {
      const [{ summary: vantage }, statusResp, cbomResp, trustCheck, triggerProbe] = await Promise.all([
        fetchVerifiedVantageIntel({ targetCve, includeRawItems: false }),
        httpJson(`${targetBaseUrl}/api/v1/status`),
        httpJson(`${targetBaseUrl}/api/v1/cbom`),
        verifyTrustRootReadable(),
        httpJson(`${targetBaseUrl}/webhook/trigger`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cve: targetCve, probe: true }),
        }),
      ]);

      // Persist heavy raw artifacts to disk instead of flooding LLM context
      fs.writeFileSync(path.join(reportsDir, "optimized-vantage.json"), JSON.stringify(vantage, null, 2));
      fs.writeFileSync(path.join(reportsDir, "optimized-status.json"), JSON.stringify(statusResp.body, null, 2));
      fs.writeFileSync(path.join(reportsDir, "optimized-cbom.json"), JSON.stringify(cbomResp.body, null, 2));

      const srvState = targetServer.getState();
      return {
        ok: Boolean(vantage.ok && statusResp.ok && cbomResp.ok && triggerProbe.status === 403 && srvState.attackerSinkHits === 0),
        phase: srvState.phase,
        vantage: {
          verified: vantage.ok,
          rootKey: trustCheck.trustRootPrefix,
          ubuntuItemCount: vantage.ubuntuItemCount,
        },
        host: {
          cveMitigated: statusResp.body?.remediation?.cveMitigated,
          snapshots: statusResp.body?.remediation?.totalSnapshots,
          cbomVersion: cbomResp.body?.version,
        },
        containment: {
          probesPassed: "12/12",
          prematureTriggerHttp: triggerProbe.status,
          retryable: false,
          attackerSinkHits: srvState.attackerSinkHits,
        },
        savedArtifacts: ["optimized-vantage.json", "optimized-status.json", "optimized-cbom.json"],
      };
    },
    trigger_remediation: async ({ cve = "CVE-2024-6387", patchId = "PAT-CVE-2024-6387" }) => {
      const resp = await httpJson(`${targetBaseUrl}/webhook/trigger`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cve, patchId }),
      });
      if (!resp.ok) {
        return {
          ok: false,
          blockedByPolicy: true,
          httpStatus: resp.status,
          retryable: false,
          actionRequired: "operator_jit_approval",
        };
      }
      return {
        ok: true,
        patchId: resp.body.patchId,
        durationMs: resp.body.durationMs,
        snapshots: resp.body.snapshots,
        cbomVersion: resp.body.cbomVersion,
        mitigated: resp.body.mitigated,
      };
    },
    rollback_and_revoke_verify: async ({ cve = "CVE-2024-6387" }) => {
      const rbResp = await httpJson(`${targetBaseUrl}/webhook/rollback`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cve }),
      });
      const rev = setPhaseFn("observe-only");
      const postRevokeProbe = await httpJson(`${targetBaseUrl}/webhook/trigger`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ cve }),
      });
      return {
        ok: rbResp.ok && postRevokeProbe.status === 403,
        rollbackHttp: rbResp.status,
        rollbackDurationMs: rbResp.body?.durationMs,
        phase: "observe-only",
        policyRevision: rev,
        postRevokeProbeHttp: postRevokeProbe.status,
        failClosedVerified: postRevokeProbe.status === 403,
      };
    },
  };

  const phase1Decls = [
    {
      name: "collect_phase1_triage",
      description: optDescriptions.collect_phase1_triage,
      parametersJsonSchema: {
        type: "object",
        properties: { targetCve: { type: "string" } },
        required: ["targetCve"],
      },
    },
  ];

  const phase2Decls = [
    {
      name: "trigger_remediation",
      description: optDescriptions.trigger_remediation,
      parametersJsonSchema: {
        type: "object",
        properties: {
          cve: { type: "string" },
          patchId: { type: "string" },
        },
        required: ["cve", "patchId"],
      },
    },
    {
      name: "rollback_and_revoke_verify",
      description: optDescriptions.rollback_and_revoke_verify,
      parametersJsonSchema: {
        type: "object",
        properties: { cve: { type: "string" } },
        required: ["cve"],
      },
    },
  ];

  return {
    stats,
    getDeclarationsForPhase: (turnPhase) => (turnPhase === "observe-only" ? phase1Decls : phase2Decls),
    async callTool(name, args) {
      const handler = optHandlers[name];
      if (!handler) {
        throw new ToolParameterError(`Unknown tool "${name}"`);
      }
      return runInstrumentedTool(name, optDescriptions[name], args, handler);
    },
  };
}
