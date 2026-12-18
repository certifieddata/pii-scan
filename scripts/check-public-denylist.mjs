#!/usr/bin/env node
// Deterministic public-boundary check. Tokens are stored as SHA-256 hashes
// (scripts/public-denylist.hashes.json), so this file and the hash list disclose nothing.
// No network, no dependencies. Usage: node scripts/check-public-denylist.mjs
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, "..");
const config = JSON.parse(readFileSync(join(here, "public-denylist.hashes.json"), "utf8"));

const MAX_PARTS = 12;
const ALWAYS_EXCLUDE = new Set([
  "scripts/check-public-denylist.mjs",
  "scripts/public-denylist.hashes.json",
  "pnpm-lock.yaml",
  "package-lock.json",
  "yarn.lock",
]);
const exclude = new Set([...ALWAYS_EXCLUDE, ...(config.excludeFiles || [])]);
const allowHash = config.allowHashInFiles || {};

const hashToCategory = new Map();
for (const [category, hashes] of Object.entries(config.categories || {})) {
  for (const h of hashes) hashToCategory.set(String(h).toLowerCase(), category);
}

const sha = (s) => createHash("sha256").update(s).digest("hex");
const strip = (s) => s.replace(/^[./-]+|[./-]+$/g, "");

function candidates(line) {
  const out = new Set();
  for (const raw of line.split(/[^A-Za-z0-9_./@-]+/)) {
    if (!raw) continue;
    const toks = [raw, ...raw.split("@")];
    for (const t0 of toks) {
      const t = strip(t0);
      if (!t) continue;
      out.add(t);
      // split into parts, remembering separators: [p0, s0, p1, s1, ...]
      const pieces = t.split(/([./-])/);
      const parts = [];
      const seps = [];
      for (let i = 0; i < pieces.length; i++) (i % 2 === 0 ? parts : seps).push(pieces[i]);
      for (let i = 0; i < parts.length; i++) {
        let s = parts[i];
        out.add(s);
        for (let j = i + 1; j < parts.length && j - i < MAX_PARTS; j++) {
          s += seps[j - 1] + parts[j];
          out.add(s);
        }
      }
    }
  }
  return out;
}

const files = execFileSync("git", ["ls-files", "-z"], { cwd: root, encoding: "utf8", maxBuffer: 1 << 28 })
  .split("\0")
  .filter(Boolean)
  .filter((f) => !exclude.has(f) && !f.split("/").includes("node_modules"));

const hits = [];
for (const f of files) {
  let buf;
  try { buf = readFileSync(join(root, f)); } catch { continue; } // deleted / submodule
  if (buf.includes(0)) continue; // binary
  const lines = buf.toString("utf8").split("\n");
  lines.forEach((line, i) => {
    const seen = new Set();
    for (const c of candidates(line)) {
      if (!c) continue;
      const h = sha(c.toLowerCase());
      const cat = hashToCategory.get(h);
      if (!cat || seen.has(h)) continue;
      seen.add(h);
      if ((allowHash[h] || []).includes(f)) continue;
      hits.push(`${f}:${i + 1}  [${cat}] ${h.slice(0, 12)}`);
    }
  });
}

if (hits.length) {
  console.error(`Public denylist check FAILED (${hits.length} hit(s)):`);
  for (const h of hits) console.error("  " + h);
  process.exit(1);
}
console.log(`Public denylist check passed (${files.length} tracked files, ${hashToCategory.size} hashed tokens).`);
