#!/usr/bin/env node
/**
 * pii-scan CLI
 *
 * Scans CSV or JSON dataset files for likely PII patterns.
 * Runs entirely locally. No data leaves your machine.
 *
 * Usage:
 *   npx @certifieddata/pii-scan ./dataset.csv
 *   npx @certifieddata/pii-scan ./records.json
 *   npx @certifieddata/pii-scan ./data.csv --json        # JSON output
 *   npx @certifieddata/pii-scan ./data.csv --sarif       # SARIF 2.1.0 output
 *   npx @certifieddata/pii-scan ./data.csv --emit-handoff
 *   npx @certifieddata/pii-scan ./data.csv --output-handoff handoff.json
 *   npx @certifieddata/pii-scan ./data.csv --open-generate
 *   npx @certifieddata/pii-scan ./data.csv --no-color    # plain text
 *
 * DISCLAIMER: This tool is a diagnostic aid, not a compliance control.
 * It does NOT guarantee detection of all PII. False positives and
 * negatives are possible. Do not rely on this tool as a substitute
 * for proper data governance or legal review.
 */
export {};
//# sourceMappingURL=cli.d.ts.map