/**
 * Report viewer downloads go through the audited server export (GET /cases/{id}/reports/export), never a file built in
 * the browser. The server stamps every output as an UNAPPROVED DRAFT (Markdown banner, JSON release_status, "-DRAFT-"
 * filename) and writes a case_report_exported audit row (security audit 2026-12-07, AS-04 / E-01). The file saved is
 * exactly the server's content under the server's filename. The approved, outward-facing release remains the
 * multi-source export.
 */
import type { ReportExportResponse } from '../types';

export type ReportExportFormat = 'markdown' | 'json';
export type ReportExportView = 'bundle' | 'executive' | 'technical' | 'detection';

export type ReportExporter = (
  caseId: string,
  params: { format: ReportExportFormat; view: ReportExportView }
) => Promise<ReportExportResponse>;

export type FileSaver = (filename: string, content: string, mimeType: string) => void;

/** Fixed text: server or network error text is never echoed. */
export const REPORT_EXPORT_FAILED =
  'The draft report could not be exported from the server. Nothing was downloaded. Check your case access and try again.';

/** Returns null on success, otherwise the fixed failure message. Never throws. */
export async function exportDraftReport(
  exporter: ReportExporter,
  caseId: string,
  format: ReportExportFormat,
  view: ReportExportView,
  save: FileSaver
): Promise<string | null> {
  try {
    const out = await exporter(caseId, { format, view });
    if (!out || typeof out.content !== 'string' || typeof out.filename !== 'string' || !out.filename) {
      return REPORT_EXPORT_FAILED;
    }
    save(out.filename, out.content, format === 'json' ? 'application/json' : 'text/markdown');
    return null;
  } catch {
    return REPORT_EXPORT_FAILED;
  }
}
