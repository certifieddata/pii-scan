/**
 * SARIF 2.1.0 output for @certifieddata/pii-scan.
 *
 * Enables GitHub Code Scanning and any SARIF-aware security tool to ingest
 * pii-scan findings as structured alerts. The SARIF log does not contain
 * raw row values — only pattern metadata, column names, and aggregate counts.
 *
 * Spec: https://docs.oasis-open.org/sarif/sarif/v2.1.0/
 */
import type { ScanResult } from "./scanner.js";
export interface SarifLog {
    $schema: string;
    version: string;
    runs: Array<Record<string, unknown>>;
}
export interface BuildSarifOptions {
    /** Package version of the scanner emitting this log. */
    toolVersion?: string;
    /** Root URI to resolve relative artifact locations against. */
    sourceRoot?: string;
}
export declare function buildSarif(result: ScanResult, opts?: BuildSarifOptions): SarifLog;
//# sourceMappingURL=sarif.d.ts.map