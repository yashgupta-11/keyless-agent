// Scanning files for secrets. Output never contains a value: only where it is,
// which rule matched, and a short fingerprint (an HMAC keyed by the vault, or by a
// key that lives only for this process when there is no vault) so the same secret
// can be recognised across files without the fingerprint giving a weak password away.
import fs from 'node:fs';
import { readLines } from '../util/fsx.ts';
import { fingerprint, type Detector, type Severity } from './detectors.ts';
import type { FileKind, Target } from './targets.ts';

export interface Finding {
  line: number;
  column: number;
  rule: string;
  severity: Severity;
  vault?: string;
  fingerprint: string;
  length: number;
}

export interface FileReport {
  path: string;
  kind: FileKind;
  why: string;
  bytes: number;
  findings: Finding[];
  error?: string;
  /** Set when the file was not read: "binary" for a file with a NUL byte in its first 8000 bytes. */
  skipped?: string;
}

/**
 * True for a file whose first 8000 bytes hold a NUL byte, the test git uses. Scan and
 * clean read text only: a SQLite database or other binary store rewritten with a value
 * of another length is corrupt.
 */
export function isBinaryFile(file: string): boolean {
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.alloc(8000);
    const n = fs.readSync(fd, buf, 0, 8000, 0);
    return buf.subarray(0, n).includes(0);
  } finally {
    fs.closeSync(fd);
  }
}

export interface ScanSummary {
  files: number;
  /** Files not read because they are binary. */
  binary: number;
  bytes: number;
  filesWithFindings: number;
  findings: number;
  high: number;
  medium: number;
  vault: number;
  byRule: Record<string, number>;
  byKind: Record<string, { files: number; findings: number }>;
}

export async function scanFile(target: Target, detector: Detector, fingerprintKey?: Buffer): Promise<FileReport> {
  const report: FileReport = { path: target.path, kind: target.kind, why: target.why, bytes: 0, findings: [] };
  try {
    report.bytes = fs.statSync(target.path).size;
    if (isBinaryFile(target.path)) {
      report.skipped = 'binary';
      return report;
    }
    for await (const { text, no } of readLines(target.path)) {
      for (const hit of detector.scan(text)) {
        report.findings.push({
          line: no,
          column: hit.start + 1,
          rule: hit.rule,
          severity: hit.severity,
          vault: hit.vault,
          fingerprint: fingerprint(hit.decoded ?? hit.value, fingerprintKey),
          length: (hit.decoded ?? hit.value).length,
        });
      }
    }
  } catch (err) {
    report.error = (err as NodeJS.ErrnoException).code ?? (err as Error).message;
  }
  return report;
}

export async function scanTargets(targets: Target[], detector: Detector, concurrency = 4, fingerprintKey?: Buffer): Promise<FileReport[]> {
  const reports: FileReport[] = new Array(targets.length);
  let next = 0;
  const worker = async () => {
    for (;;) {
      const i = next++;
      const t = targets[i];
      if (!t) return;
      reports[i] = await scanFile(t, detector, fingerprintKey);
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, targets.length) }, worker));
  return reports;
}

export function summarize(reports: FileReport[]): ScanSummary {
  const s: ScanSummary = { files: reports.length, binary: reports.filter((r) => r.skipped === 'binary').length, bytes: 0, filesWithFindings: 0, findings: 0, high: 0, medium: 0, vault: 0, byRule: {}, byKind: {} };
  for (const r of reports) {
    s.bytes += r.bytes;
    const k = (s.byKind[r.kind] ??= { files: 0, findings: 0 });
    if (r.findings.length > 0) {
      s.filesWithFindings++;
      k.files++;
    }
    k.findings += r.findings.length;
    for (const f of r.findings) {
      s.findings++;
      if (f.severity === 'high') s.high++;
      else s.medium++;
      if (f.vault) s.vault++;
      s.byRule[f.rule] = (s.byRule[f.rule] ?? 0) + 1;
    }
  }
  return s;
}
