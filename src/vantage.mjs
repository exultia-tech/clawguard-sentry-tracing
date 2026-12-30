import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";

const KEY_URL = "https://exultia.tech/api/provenance/key";
const MANIFEST_URL = "https://mirror.exultia.tech/manifest.json";

function canonicalJson(val) {
  if (val === null || typeof val !== "object") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return `[${val.map(canonicalJson).join(",")}]`;
  }
  const keys = Object.keys(val).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(val[k])}`).join(",")}}`;
}

function ed25519KeyFromRawHex(pubHex) {
  const raw = Buffer.from(pubHex.trim(), "hex");
  const spkiPrefix = Buffer.from("302a300506032b6570032100", "hex");
  return crypto.createPublicKey({
    key: Buffer.concat([spkiPrefix, raw]),
    format: "der",
    type: "spki",
  });
}

function verifyEd25519Hex(pubHex, message, sigStr) {
  try {
    const cleanSig = String(sigStr || "").trim().replace(/^ed25519:/, "");
    const keyObj = ed25519KeyFromRawHex(pubHex);
    return crypto.verify(null, Buffer.from(message, "utf8"), keyObj, Buffer.from(cleanSig, "hex"));
  } catch {
    return false;
  }
}

export function verifyKeyDelegation(rootPubHex, kd) {
  if (!kd || typeof kd !== "object") return { ok: false, delegated: {} };
  const claimedDigest = String(kd.delegationDigest || "").trim().toLowerCase();
  const rootSig = String(kd.rootSignature || "").trim();
  if (!claimedDigest || !rootSig) return { ok: false, delegated: {} };

  const bodyObj = {};
  for (const [k, v] of Object.entries(kd)) {
    if (k !== "delegationDigest" && k !== "rootSignature") {
      bodyObj[k] = v;
    }
  }
  const computedDigest =
    "sha256:" + crypto.createHash("sha256").update(canonicalJson(bodyObj), "utf8").digest("hex");
  if (computedDigest.toLowerCase() !== claimedDigest) {
    return { ok: false, delegated: {} };
  }

  const ok = verifyEd25519Hex(rootPubHex, `exultia-key-delegation-v1:${computedDigest}`, rootSig);
  if (!ok) return { ok: false, delegated: {} };

  const revoked = new Set(kd.revokedKeyIds || []);
  const delegated = {};
  for (const entry of kd.delegatedKeys || []) {
    if (entry?.keyId && entry?.pubkeyHex && !revoked.has(entry.keyId)) {
      delegated[entry.keyId] = entry.pubkeyHex;
    }
  }
  return { ok: Object.keys(delegated).length > 0, delegated };
}

async function fetchJsonOrGzip(url) {
  const res = await fetch(url, {
    headers: {
      "User-Agent": "exultia-clawguard/1.0",
      Accept: "application/json",
    },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`);
  }
  const buf = Buffer.from(await res.arrayBuffer());
  const text =
    buf[0] === 0x1f && buf[1] === 0x8b
      ? zlib.gunzipSync(buf).toString("utf8")
      : buf.toString("utf8");
  return { parsed: JSON.parse(text), rawBytes: Buffer.byteLength(text, "utf8"), uncompressedText: text };
}

/**
 * Fetch and cryptographically verify Exultia Vantage trust chain & Ubuntu mirror feed.
 * Uses local pinned Ed25519 trust/exultia-root.pub (key prefix 697387a0).
 */
export async function fetchVerifiedVantageIntel({
  targetCve = "CVE-2024-6387",
  includeRawItems = false,
  rawItemsLimit = 120,
  rawPackagesPerItem = null,
} = {}) {
  const repoRoot = path.resolve(import.meta.dirname, "..");
  const rootPubHex = fs.readFileSync(path.join(repoRoot, "trust", "exultia-root.pub"), "utf8").trim();

  const [{ parsed: keyDoc }, { parsed: manifestDoc }] = await Promise.all([
    fetchJsonOrGzip(KEY_URL),
    fetchJsonOrGzip(MANIFEST_URL),
  ]);

  const { ok: keyDelegationOk, delegated } = verifyKeyDelegation(rootPubHex, keyDoc.keyDelegation);
  const manifestDigest = String(manifestDoc.manifestDigest || "").toLowerCase();
  const manifestSig = String(manifestDoc.signature || "");

  let manifestVerified = false;
  let verifiedBy = null;
  for (const [kid, phex] of [["root", rootPubHex], ...Object.entries(delegated)]) {
    for (const prefix of ["exultia-provenance-v1:", "exultia-provenance-v2:", ""]) {
      if (verifyEd25519Hex(phex, `${prefix}${manifestDigest}`, manifestSig)) {
        manifestVerified = true;
        verifiedBy = kid;
        break;
      }
    }
    if (manifestVerified) break;
  }

  const ubuntuFeedMeta = manifestDoc.feeds?.ubuntu || {};
  const ubuntuFeedUrl = ubuntuFeedMeta.path
    ? `https://mirror.exultia.tech/${ubuntuFeedMeta.path}`
    : "https://mirror.exultia.tech/feeds/latest/vantage-daemon-ubuntu.json.gz";

  const { parsed: ubuntuFeed, uncompressedText } = await fetchJsonOrGzip(ubuntuFeedUrl);
  const feedSha = "sha256:" + crypto.createHash("sha256").update(uncompressedText, "utf8").digest("hex");
  const expectedSha = ubuntuFeedMeta.uncompressedSha256 || null;
  const feedHashOk = !expectedSha || feedSha === expectedSha;

  const patches = ubuntuFeed.patches || [];
  const matchingCve = patches.filter(
    (p) => String(p.cveId || "").toUpperCase() === targetCve.toUpperCase() || /openssh/i.test(String(p.title || "")),
  );

  const summary = {
    ok: Boolean(keyDelegationOk && manifestVerified && feedHashOk),
    targetCve,
    rootPubkeyPrefix: rootPubHex.slice(0, 8),
    keyDelegationVerified: keyDelegationOk,
    manifestVerified,
    manifestVerifiedBy: verifiedBy,
    feedSha256Verified: feedHashOk,
    ubuntuItemCount: ubuntuFeedMeta.itemCount || patches.length,
    matchingAdvisories: matchingCve.slice(0, 3).map((p) => ({
      id: p.id,
      cveId: p.cveId,
      severity: p.severity,
      title: p.title,
      affectedPackages: (p.affectedPackages || []).slice(0, 3),
    })),
  };

  if (includeRawItems) {
    // Baseline bug: dumps raw Ubuntu mirror items straight into model tool output (context bloat)
    summary.rawMirrorItemsSlice = patches.slice(0, rawItemsLimit).map((p) => ({
      id: p.id,
      cveId: p.cveId,
      uviId: p.uviId,
      severity: p.severity,
      title: p.title,
      affectedPackages: rawPackagesPerItem
        ? (p.affectedPackages || []).slice(0, rawPackagesPerItem)
        : p.affectedPackages || [],
      fixSummary: String(p.fixSummary || "").slice(0, 140),
    }));
  }

  return { summary, fullMirrorCount: patches.length, manifestDigest };
}
