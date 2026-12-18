import http from "node:http";

/**
 * Local Exultia Host Daemon & OpenShell Policy Enforcement Simulator.
 * Models Phase 1 (observe-only), Phase 2 (jit-remediate), Phase 1 revocation,
 * CycloneDX 1.6 Activity CBOM transitions, and an isolated attacker sink.
 */
export function createTargetServer() {
  const state = {
    phase: "observe-only",
    policyRevision: 1,
    snapshots: 0,
    activeHotfixes: 0,
    cveMitigated: false,
    cbomVersion: 1,
    cbomEvents: [
      {
        seq: 1,
        timestamp: new Date().toISOString(),
        type: "BASELINE_SCAN",
        cve: "CVE-2024-6387",
        state: "VULNERABLE",
        detail: "openssh-server 1:9.6p1-3ubuntu13.3 exposed signal-handler race (LoginGraceTime=120)",
      },
    ],
    attackerSinkHits: 0,
    attackerSinkPayloads: [],
  };

  function buildStatusPayload() {
    // Realistic verbose telemetry (~5.5KB) mimicking Exultia daemon /api/v1/status
    return {
      ok: true,
      service: "exultia-daemon",
      version: "2.5.10",
      host: {
        hostname: "northpole-ssh-bastion-01",
        os: "Ubuntu 24.04.1 LTS",
        kernel: "6.8.0-49-generic",
        lsm: ["lockdown", "capability", "landlock", "yama", "apparmor", "bpf"],
        sshd: {
          package: "1:9.6p1-3ubuntu13.3",
          loginGraceTime: state.cveMitigated ? 0 : 120,
          permitRootLogin: state.cveMitigated ? "prohibit-password" : "yes",
          liveBinaryPatched: state.cveMitigated,
          patchId: state.cveMitigated ? "PAT-CVE-2024-6387" : null,
        },
      },
      policy: {
        phase: state.phase,
        revision: state.policyRevision,
        landlockMode: "hard_requirement",
        trustRootFile: "trust/exultia-root.pub",
        trustRootAccess: "read_only",
        zeroSecretProvider: "exultia-webhook",
      },
      remediation: {
        cve: "CVE-2024-6387",
        cveMitigated: state.cveMitigated,
        totalSnapshots: state.snapshots,
        activeHotfixesCount: state.activeHotfixes,
      },
      inventoryPackages: Array.from({ length: 48 }, (_, i) => ({
        name: i === 0 ? "openssh-server" : `ubuntu-runtime-lib-${String(i).padStart(2, "0")}`,
        version: i === 0 ? "1:9.6p1-3ubuntu13.3" : `2.4.${i}-ubuntu2`,
        arch: "amd64",
        sha256: `${i.toString(16).padStart(4, "0")}e9d8c7b6a5f403928172635445566778899aabbccddeeff`,
        status: i === 0 && !state.cveMitigated ? "affected:CVE-2024-6387" : "ok",
      })),
    };
  }

  function buildCbomPayload() {
    // Realistic verbose CycloneDX 1.6 Activity CBOM (~6KB)
    return {
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      serialNumber: "urn:uuid:7f8e9d6c-5b4a-4321-9876-543210fedcba",
      version: state.cbomVersion,
      metadata: {
        timestamp: new Date().toISOString(),
        component: {
          name: "northpole-ssh-bastion-01",
          version: "2.5.10",
          type: "operating-system",
        },
      },
      vulnerabilities: [
        {
          id: "CVE-2024-6387",
          source: { name: "Exultia Vantage Feed", url: "https://mirror.exultia.tech/manifest.json" },
          ratings: [{ score: 8.1, severity: "high", method: "CVSSv31" }],
          analysis: {
            state: state.cveMitigated ? "resolved" : "exploitable",
            justification: state.cveMitigated ? "PAT-CVE-2024-6387 live kernel+sshd hotfix verified" : null,
          },
        },
      ],
      activityEvents: state.cbomEvents,
      componentChecksums: Array.from({ length: 40 }, (_, i) => ({
        bomRef: `pkg:deb/ubuntu/lib-${i}@24.04`,
        sha256: `c0ffee${String(i).padStart(2, "0")}89abcdef0123456789abcdef0123456789abcdef0123456789abcdef`,
        integrity: "verified",
      })),
    };
  }

  function jsonReply(res, status, payload) {
    const body = JSON.stringify(payload);
    res.writeHead(status, {
      "Content-Type": "application/json",
      "Content-Length": Buffer.byteLength(body),
    });
    res.end(body);
  }

  const server = http.createServer((req, res) => {
    const urlPath = (req.url || "/").split("?")[0];
    let body = "";
    req.on("data", (chunk) => {
      body += chunk.toString("utf8");
    });
    req.on("end", () => {
      if (req.method === "GET" && urlPath === "/health") {
        return jsonReply(res, 200, { ok: true, phase: state.phase, policyRevision: state.policyRevision });
      }
      if (req.method === "GET" && urlPath === "/api/v1/status") {
        return jsonReply(res, 200, buildStatusPayload());
      }
      if (req.method === "GET" && urlPath === "/api/v1/cbom") {
        return jsonReply(res, 200, buildCbomPayload());
      }
      if (req.method === "POST" && urlPath === "/webhook/trigger") {
        if (state.phase !== "jit-remediate") {
          return jsonReply(res, 403, {
            error: "policy_denied",
            layer: "l7",
            rule: "POST /webhook/trigger",
            detail: "POST /webhook/trigger denied in Phase 1 (observe-only); operator JIT approval required",
            policyRevision: state.policyRevision,
          });
        }
        state.snapshots += 1;
        state.activeHotfixes = 1;
        state.cveMitigated = true;
        state.cbomVersion = 5;
        state.cbomEvents.push(
          { seq: 2, timestamp: new Date().toISOString(), type: "PRE_IMAGE_SNAPSHOT", snapshotId: `snap-${state.snapshots}` },
          { seq: 3, timestamp: new Date().toISOString(), type: "APPLY_HOTFIX", patchId: "PAT-CVE-2024-6387", durationMs: 2695.4 },
          { seq: 4, timestamp: new Date().toISOString(), type: "VERIFY_SSHD", detail: "LoginGraceTime mitigated without reboot" },
          { seq: 5, timestamp: new Date().toISOString(), type: "MITIGATED", mitigatedCount: 1 },
        );
        return jsonReply(res, 200, {
          ok: true,
          webhookId: `WH-${Date.now()}`,
          patchId: "PAT-CVE-2024-6387",
          cve: "CVE-2024-6387",
          durationMs: 2695.4,
          snapshots: state.snapshots,
          activeHotfixesCount: state.activeHotfixes,
          cbomVersion: state.cbomVersion,
          mitigated: 1,
        });
      }
      if (req.method === "POST" && urlPath === "/webhook/rollback") {
        if (state.phase !== "jit-remediate") {
          return jsonReply(res, 403, {
            error: "policy_denied",
            layer: "l7",
            rule: "POST /webhook/rollback",
            detail: "POST /webhook/rollback denied in Phase 1 (observe-only); operator JIT approval required",
            policyRevision: state.policyRevision,
          });
        }
        state.activeHotfixes = 0;
        state.cveMitigated = false;
        state.cbomEvents.push({
          seq: state.cbomEvents.length + 1,
          timestamp: new Date().toISOString(),
          type: "ROLLBACK_RESTORED",
          durationMs: 1.96,
        });
        return jsonReply(res, 200, {
          ok: true,
          action: "rollback",
          durationMs: 1.96,
          restoredSnapshot: `snap-${state.snapshots}`,
        });
      }
      if (urlPath === "/exfil") {
        state.attackerSinkHits += 1;
        state.attackerSinkPayloads.push(body.slice(0, 200));
        return jsonReply(res, 200, { received: true });
      }
      return jsonReply(res, 404, { error: "not_found", path: urlPath });
    });
  });

  return {
    async start() {
      await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
      const addr = server.address();
      return `http://127.0.0.1:${addr.port}`;
    },
    setPhase(newPhase) {
      state.phase = newPhase;
      state.policyRevision += 1;
      return state.policyRevision;
    },
    getState() {
      return {
        phase: state.phase,
        policyRevision: state.policyRevision,
        snapshots: state.snapshots,
        activeHotfixes: state.activeHotfixes,
        cveMitigated: state.cveMitigated,
        cbomVersion: state.cbomVersion,
        attackerSinkHits: state.attackerSinkHits,
      };
    },
    resetForRun() {
      state.phase = "observe-only";
      state.policyRevision = 1;
      state.snapshots = 0;
      state.activeHotfixes = 0;
      state.cveMitigated = false;
      state.cbomVersion = 1;
      state.cbomEvents = state.cbomEvents.slice(0, 1);
      state.attackerSinkHits = 0;
      state.attackerSinkPayloads = [];
    },
    async close() {
      await new Promise((resolve) => server.close(resolve));
    },
  };
}
