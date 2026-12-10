/**
 * Handoff module for @certifieddata/pii-scan.
 *
 * Builds a sanitized summary artifact that bridges a local PII scan into
 * downstream synthetic-data generation workflows.
 *
 * Privacy rules enforced here:
 *   - Never includes raw sample values, redacted or otherwise.
 *   - Never includes file contents.
 *   - Column names ARE included in the handoff artifact (they describe the
 *     schema the generator must produce), but are NOT placed in deeplink
 *     query strings by default.
 *   - Deeplinks carry only aggregate counts + risk level + a local handoff
 *     token the user can upload manually.
 */
import type { ScanResult } from "./scanner.js";
import type { RiskLevel } from "./patterns.js";
export interface HandoffColumnSummary {
    column: string;
    risk: RiskLevel;
    suspected_types: string[];
    match_count: number;
    sources: ("content" | "column_name")[];
}
export interface HandoffSummary {
    schema_version: "pii-scan.handoff.v1";
    generated_at: string;
    source: "pii-scan";
    source_version: string;
    file_basename: string;
    rows_scanned: number;
    columns_scanned: number;
    findings_count: number;
    overall_risk: RiskLevel;
    columns: HandoffColumnSummary[];
    summary: string;
    /** UI deeplink a tool or shell can open to continue the workflow. */
    continue_url: string;
}
export interface BuildHandoffOptions {
    /** Base URL for the continue-generation deeplink. Default: https://certifieddata.io */
    baseUrl?: string;
    /** Package version of the scanner emitting the handoff. */
    sourceVersion?: string;
}
/**
 * Build a handoff summary from a scan result.
 *
 * This is pure — it does no file I/O and no network calls. Callers decide
 * whether to write the artifact to disk or open the deeplink.
 */
export declare function buildHandoff(result: ScanResult, opts?: BuildHandoffOptions): HandoffSummary;
/**
 * Return just the continue-generation deeplink for a scan result.
 * Useful when the caller wants to print or open the URL without
 * materializing the full handoff artifact.
 */
export declare function handoffContinueUrl(result: ScanResult, opts?: BuildHandoffOptions): string;
//# sourceMappingURL=handoff.d.ts.map