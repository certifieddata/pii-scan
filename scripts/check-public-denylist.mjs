#!/usr/bin/env node
// Deterministic public-repo denylist check. No network, no dependencies.
// Fails if any tracked file (including tracked dist/ build output) contains an
// exact denylisted token. Matching is plain substring, so PII patterns and
// fixtures are not affected unless they contain one of these exact tokens.
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const SELF = 'scripts/check-public-denylist.mjs';
const SKIP_FILES = new Set([SELF, 'pnpm-lock.yaml']);
const SKIP_PREFIXES = ['.git/', 'node_modules/'];

const DENYLIST = [
  // private repo paths
  'certifieddata-platform',
  'apps/next-web/',
  'shared/metabot-content',
  // internal domain
  'usatmnet.com',
  // internal server env var names
  'DATABASE_URL',
  'STRIPE_WEBHOOK_SECRET',
  'STRIPE_SECRET_KEY',
  'CERT_SIGNING_KEY_ID',
  'AGENT_PAYMENT_GATE_ENABLED',
  'X402_LIVE_ENABLED',
  'MACHINE_PAYMENTS_LIVE_ENABLED',
  // internal DB table names
  'certificate_signing_keys',
  'audit_vault_records',
  'payment_receipts',
  'dataset_licenses',
  'rate_limits',
];

const files = execFileSync('git', ['ls-files', '-z'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
  .split('\0')
  .filter(Boolean)
  .filter((f) => !SKIP_FILES.has(f) && !SKIP_PREFIXES.some((p) => f.startsWith(p)));

const hits = [];
for (const file of files) {
  let text;
  try {
    text = readFileSync(file, 'latin1'); // byte-wise; tokens are ASCII
  } catch {
    continue; // e.g. deleted in working tree
  }
  const lines = text.split('\n');
  lines.forEach((line, i) => {
    const lower = line.toLowerCase();
    for (const token of DENYLIST) {
      if (lower.includes(token.toLowerCase())) hits.push(`${file}:${i + 1}: ${token}`);
    }
  });
}

if (hits.length > 0) {
  console.error(`Public denylist check FAILED (${hits.length} hit(s)). Only the token is shown:`);
  for (const h of hits) console.error(`  ${h}`);
  process.exit(1);
}
console.log(`Public denylist check passed (${files.length} tracked files scanned).`);
