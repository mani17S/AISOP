/**
 * AISOP Centralized API Client Service.
 *
 * Security Invariants:
 * - Pure in-memory / sessionStorage API credential management (zero long-lived localStorage persistence).
 * - Storage Boundary Notice: sessionStorage is used exclusively for tab-scoped convenience
 *   persistence across page refreshes. sessionStorage is accessible to any script in the
 *   origin context and is NOT an XSS mitigation boundary. Primary defense against XSS is
 *   enforced via strict server-side CSP, React JSX contextual output encoding, and zero innerHTML usage.
 * - Sanitized client-side error normalization (defense-in-depth against backend information disclosure).
 * - Zero token/key logging in error handlers or console output.
 * - Typed request/response contracts for all endpoints.
 * - Rate-limit retry-after awareness (RFC 6585).
 */

import {
  AlertAdaptersResponse,
  AlertDetailResponse,
  AlertIngestRequest,
  AlertIngestResponse,
  AlertSummaryItem,
  CaseAuditEventItem,
  CaseCreateRequest,
  CaseInvestigationSynthesizeRequest,
  CaseResponse,
  LeadCandidate,
  CaseScopedEvidenceItem,
  CaseSeverity,
  HealthResponse,
  MeResponse,
  MfaEnrolment,
  MfaStatus,
  SecurityAlertAcknowledgementRecord,
  SecurityOverview,
  AssuranceOverview,
  GateCheckResult,
  InvestigationReportBundle,
  InvestigationValidationResult,
  DomainImportResult,
  MultiSourceInvestigation,
  MultiSourceReview,
  MultiSourceReviewRequest,
  MultiSourceSectionName,
  MultiSourceStartRequest,
  NormalizedEventSummary,
  PaginatedResponse,
  ReportExportResponse,
  StressTestResult,
  VerdictHistoryRun,
  DetectionCandidates,
  DetectionReview,
  IntegrityCheck,
  IntegrityHistoryItem,
  AwaitingReviewItem,
} from '../types';

import { normalizeApiKey } from '../utils/apiKey';
import { ApiError, apiErrorFromResponse, networkApiError, safeRequestId, unreadableResponseError } from './errors';

const AISOP_KEY_SHAPE = /aisop_(?:live|test)_[0-9a-f]{16}_[0-9a-f]{64}/g;

/** The header that carries a two-step verification code for one sensitive request (ADR-015 option 1). Never stored. */
export const STEP_UP_HEADER = 'X-AISOP-TOTP';

/** Headers for one request: the 6-digit code when the caller has one, nothing otherwise. */
export const stepUpHeaders = (code?: string): Record<string, string> => (code ? { [STEP_UP_HEADER]: code } : {});

class ApiClient {
  private inMemoryApiKey: string = '';
  /** Empty in development (the Vite proxy forwards /api). Set VITE_API_BASE_URL at build time for a hosted backend. */
  private baseUrl: string = (
    (import.meta as unknown as { env?: Record<string, string | undefined> }).env?.VITE_API_BASE_URL ?? ''
  ).replace(/\/+$/, '');

  constructor() {
    // Check sessionStorage only (cleared on browser tab close)
    try {
      const stored = sessionStorage.getItem('aisop_api_key');
      if (stored) {
        this.inMemoryApiKey = stored;
      }
    } catch {
      // Storage access blocked or unavailable
    }
  }

  public setApiKey(key: string, persistSession: boolean = false): void {
    this.inMemoryApiKey = normalizeApiKey(key);
    try {
      if (persistSession && this.inMemoryApiKey) {
        sessionStorage.setItem('aisop_api_key', this.inMemoryApiKey);
      } else {
        sessionStorage.removeItem('aisop_api_key');
      }
    } catch {
      // Silently handle storage exceptions
    }
  }

  public getApiKey(): string {
    return this.inMemoryApiKey;
  }

  public clearApiKey(): void {
    this.inMemoryApiKey = '';
    try {
      sessionStorage.removeItem('aisop_api_key');
    } catch {
      // Silently handle storage exceptions
    }
  }

  private getHeaders(): Record<string, string> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'Accept': 'application/json',
    };
    if (this.inMemoryApiKey) {
      // AISOP backend accepts either X-API-Key or Authorization: Bearer
      headers['X-API-Key'] = this.inMemoryApiKey;
    }
    return headers;
  }

  /**
   * Defense in depth (OWASP A02): a server message must never put the credential back on screen. The text that reaches the UI
   * has the current key, and anything shaped like an AISOP key, replaced before it is shown or logged.
   */
  private withoutKey<E extends ApiError>(error: E): E {
    const scrub = (text: string): string => {
      let out = text.replace(AISOP_KEY_SHAPE, '[key removed]');
      if (this.inMemoryApiKey.length >= 8) out = out.split(this.inMemoryApiKey).join('[key removed]');
      return out;
    };
    error.message = scrub(error.message);
    for (const field of error.fieldErrors ?? []) field.message = scrub(field.message);
    return error;
  }

  private async request<T>(
    endpoint: string,
    options: RequestInit = {}
  ): Promise<T> {
    const url = `${this.baseUrl}${endpoint}`;
    const headers = {
      ...this.getHeaders(),
      ...(options.headers as Record<string, string> | undefined),
    };

    let response: Response;
    try {
      response = await fetch(url, {
        ...options,
        headers,
      });
    } catch {
      // Never surface the runtime's raw network error text.
      throw networkApiError();
    }

    const requestIdHeader = response.headers.get('X-Request-ID');

    if (!response.ok) {
      let errorBody: unknown;
      try {
        errorBody = await response.json();
      } catch {
        // Body is not JSON: a status-based safe message is used.
      }
      throw this.withoutKey(apiErrorFromResponse(response.status, errorBody, requestIdHeader, response.headers.get('Retry-After')));
    }

    try {
      return (await response.json()) as T;
    } catch {
      throw unreadableResponseError(safeRequestId(requestIdHeader));
    }
  }

  // ── Health Probes ────────────────────────────────────────────────────────

  public async getHealth(): Promise<HealthResponse> {
    return this.request<HealthResponse>('/api/v1/health');
  }

  public async getReadiness(): Promise<HealthResponse> {
    return this.request<HealthResponse>('/api/v1/health/ready');
  }

  /** Who the server says the caller is. Presentation only: the server decides every request from the key. */
  public async getMe(signal?: AbortSignal): Promise<MeResponse> {
    return this.request<MeResponse>('/api/v1/auth/me', { signal });
  }

  // ── Two-step verification (TOTP step-up, ADR-015 option 1) ─────────────────

  /** The caller's own state and which actions need a code. Human roles only. */
  public async getMfaStatus(signal?: AbortSignal): Promise<MfaStatus> {
    return this.request<MfaStatus>('/api/v1/mfa/status', { signal });
  }

  /** Start (or restart) setting up an authenticator. Returns the setup key, only while unconfirmed. */
  public async startMfaEnrolment(): Promise<MfaEnrolment> {
    return this.request<MfaEnrolment>('/api/v1/mfa/enrol/start', { method: 'POST' });
  }

  /** Confirm the authenticator with a current 6-digit code; turns two-step verification on. */
  public async confirmMfaEnrolment(code: string): Promise<MfaStatus> {
    return this.request<MfaStatus>('/api/v1/mfa/enrol/confirm', { method: 'POST', body: JSON.stringify({ code }) });
  }

  /** Turn two-step verification off; needs a current code. */
  public async disableMfa(code: string): Promise<MfaStatus> {
    return this.request<MfaStatus>('/api/v1/mfa/turn-off', { method: 'POST', body: JSON.stringify({ code }) });
  }

  /** Security admin only: suspicious requests the server observed in the last `hours` hours (1 to 168). */
  public async getSecurityOverview(hours: number, signal?: AbortSignal): Promise<SecurityOverview> {
    return this.request<SecurityOverview>(`/api/v1/security/overview?hours=${encodeURIComponent(String(hours))}`, { signal });
  }

  /** Security admin only: acknowledge a current platform security alert with a reason (5 to 500 characters). Append-only. */
  public async acknowledgeSecurityAlert(alertId: string, reason: string): Promise<SecurityAlertAcknowledgementRecord> {
    return this.request<SecurityAlertAcknowledgementRecord>(`/api/v1/security/alerts/${encodeURIComponent(alertId)}/acknowledge`, {
      method: 'POST',
      body: JSON.stringify({ reason }),
    });
  }

  /** How verdicts are decided, the controls in force, what was measured and the known limits. Human roles only. */
  public async getAssurance(signal?: AbortSignal): Promise<AssuranceOverview> {
    return this.request<AssuranceOverview>('/api/v1/assurance', { signal });
  }

  /** Runs the evidence-sufficiency gate on its fixed scenarios now and returns each verdict. Read only. */
  public async runAssuranceGateCheck(signal?: AbortSignal): Promise<GateCheckResult> {
    return this.request<GateCheckResult>('/api/v1/assurance/gate-check', { signal });
  }

  // ── Evidence & Telemetry ─────────────────────────────────────────────────

  public async getEvents(params: {
    page?: number;
    limit?: number;
    eventType?: string;
    severity?: string;
    sourceIdentifier?: string;
  } = {}): Promise<PaginatedResponse<NormalizedEventSummary>> {
    const query = new URLSearchParams();
    if (params.page) query.append('page', params.page.toString());
    if (params.limit) query.append('limit', params.limit.toString());
    if (params.eventType) query.append('event_type', params.eventType);
    if (params.severity) query.append('severity', params.severity);
    if (params.sourceIdentifier) query.append('source_identifier', params.sourceIdentifier);

    const queryString = query.toString();
    return this.request<PaginatedResponse<NormalizedEventSummary>>(
      `/api/v1/evidence/events${queryString ? `?${queryString}` : ''}`
    );
  }

  // ── Multi-Source Alert Ingestion & Triage ────────────────────────────────

  public async getAlerts(params: {
    page?: number;
    limit?: number;
    source_type?: string;
    severity?: string;
    category?: string;
    provider?: string;
    source_identifier?: string;
    start_time?: string;
    end_time?: string;
    search?: string;
  } = {}): Promise<PaginatedResponse<AlertSummaryItem>> {
    const query = new URLSearchParams();
    if (params.page) query.append('page', params.page.toString());
    if (params.limit) query.append('limit', params.limit.toString());
    if (params.source_type) query.append('source_type', params.source_type);
    if (params.severity) query.append('severity', params.severity);
    if (params.category) query.append('category', params.category);
    if (params.provider) query.append('provider', params.provider);
    if (params.source_identifier) query.append('source_identifier', params.source_identifier);
    if (params.start_time) query.append('start_time', params.start_time);
    if (params.end_time) query.append('end_time', params.end_time);
    if (params.search) query.append('search', params.search);

    const queryString = query.toString();
    return this.request<PaginatedResponse<AlertSummaryItem>>(
      `/api/v1/alerts${queryString ? `?${queryString}` : ''}`
    );
  }

  public async getAlertDetail(alertId: string): Promise<AlertDetailResponse> {
    return this.request<AlertDetailResponse>(
      `/api/v1/alerts/${encodeURIComponent(alertId)}`
    );
  }

  public async getAlertAdapters(): Promise<AlertAdaptersResponse> {
    return this.request<AlertAdaptersResponse>('/api/v1/alerts/adapters');
  }

  public async ingestAlerts(payload: AlertIngestRequest): Promise<AlertIngestResponse> {
    return this.request<AlertIngestResponse>('/api/v1/alerts/ingest', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }

  // ── Case Management ──────────────────────────────────────────────────────

  public async getCases(params: {
    page?: number;
    limit?: number;
    status?: string;
    severity?: string;
  } = {}): Promise<PaginatedResponse<CaseResponse>> {
    const query = new URLSearchParams();
    if (params.page) query.append('page', params.page.toString());
    if (params.limit) query.append('limit', params.limit.toString());
    if (params.status) query.append('status', params.status);
    if (params.severity) query.append('severity', params.severity);

    const queryString = query.toString();
    return this.request<PaginatedResponse<CaseResponse>>(
      `/api/v1/cases${queryString ? `?${queryString}` : ''}`
    );
  }

  public async getCaseDetail(caseId: string): Promise<CaseResponse> {
    return this.request<CaseResponse>(`/api/v1/cases/${encodeURIComponent(caseId)}`);
  }

  public async createCase(data: CaseCreateRequest): Promise<CaseResponse> {
    return this.request<CaseResponse>('/api/v1/cases', {
      method: 'POST',
      body: JSON.stringify(data),
    });
  }

  public async updateCaseMetadata(
    caseId: string,
    data: { title?: string; description?: string; severity?: CaseSeverity }
  ): Promise<CaseResponse> {
    return this.request<CaseResponse>(`/api/v1/cases/${encodeURIComponent(caseId)}`, {
      method: 'PATCH',
      body: JSON.stringify(data),
    });
  }

  /** Analysts the current case lead may hand the case to. Lead only; the server applies the same rule as the transfer. */
  public async getLeadCandidates(caseId: string): Promise<LeadCandidate[]> {
    return this.request<LeadCandidate[]>(`/api/v1/cases/${encodeURIComponent(caseId)}/lead-candidates`);
  }

  /** Hand the case to another lead. Audited server-side with the reason; the caller becomes an investigator. */
  public async transferCaseLead(caseId: string, targetAnalystId: string, reason: string, totp?: string): Promise<CaseResponse> {
    return this.request<CaseResponse>(`/api/v1/cases/${encodeURIComponent(caseId)}/lead`, {
      method: 'POST',
      body: JSON.stringify({ target_analyst_id: targetAnalystId, reason }),
      headers: stepUpHeaders(totp),
    });
  }

  public async closeCase(
    caseId: string,
    closureReason: string,
    targetStatus: 'closed' | 'archived' = 'closed'
  ): Promise<CaseResponse> {
    return this.request<CaseResponse>(`/api/v1/cases/${encodeURIComponent(caseId)}/close`, {
      method: 'POST',
      body: JSON.stringify({
        status: targetStatus,
        closure_reason: closureReason,
      }),
    });
  }

  public async getCaseEvidence(
    caseId: string,
    params: { page?: number; limit?: number } = {}
  ): Promise<PaginatedResponse<CaseScopedEvidenceItem>> {
    const query = new URLSearchParams();
    if (params.page) query.append('page', params.page.toString());
    if (params.limit) query.append('limit', params.limit.toString());
    const queryString = query.toString();

    return this.request<PaginatedResponse<CaseScopedEvidenceItem>>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/evidence${queryString ? `?${queryString}` : ''}`
    );
  }

  public async linkCaseEvidence(
    caseId: string,
    evidenceId: string
  ): Promise<{ id: string; case_id: string; evidence_id: string }> {
    return this.request<{ id: string; case_id: string; evidence_id: string }>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/evidence`,
      {
        method: 'POST',
        body: JSON.stringify({ evidence_id: evidenceId }),
      }
    );
  }

  public async getCaseActivity(caseId: string): Promise<CaseAuditEventItem[]> {
    return this.request<CaseAuditEventItem[]>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/activity`
    );
  }

  // ── Multi-source investigation (Stage 4, ADR-010) ───────────────────────

  /** Human-initiated; the deterministic workflow needs no model. 201 = stored, 200 = identical evidence reused. */
  public async startMultiSourceInvestigation(
    caseId: string,
    params: MultiSourceStartRequest = {},
    signal?: AbortSignal
  ): Promise<MultiSourceInvestigation> {
    return this.request<MultiSourceInvestigation>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/investigations/multisource`,
      { method: 'POST', body: JSON.stringify(params), signal }
    );
  }

  /** Candidate Sigma rules from the case evidence (ADR-012), each validated and tested, or a reasoned abstention. Read-only. */
  public async getDetectionCandidates(caseId: string): Promise<DetectionCandidates> {
    return this.request(`/api/v1/cases/${encodeURIComponent(caseId)}/detections/candidates`);
  }

  /** Open cases the caller leads whose latest result still needs their decision. */
  public async getAwaitingReview(): Promise<{ items: AwaitingReviewItem[]; cases_checked: number; limit: number }> {
    return this.request('/api/v1/cases/awaiting-review');
  }

  /** Re-hash every preserved raw record in the case and compare with the digest recorded at ingestion. Audited. */
  public async checkEvidenceIntegrity(caseId: string): Promise<IntegrityCheck> {
    return this.request(`/api/v1/cases/${encodeURIComponent(caseId)}/evidence/integrity-check`, { method: 'POST' });
  }

  public async getIntegrityHistory(caseId: string): Promise<{ checks: IntegrityHistoryItem[] }> {
    return this.request(`/api/v1/cases/${encodeURIComponent(caseId)}/evidence/integrity-check`);
  }

  /** Case lead's decision on one exact candidate rule text (ADR-012 DE-5). */
  public async reviewDetectionRule(caseId: string, body: { rule_sha256: string; decision: 'approved' | 'rejected'; note?: string; investigation_id: string; evidence_fingerprint: string }, totp?: string): Promise<DetectionReview> {
    return this.request(`/api/v1/cases/${encodeURIComponent(caseId)}/detections/review`, { method: 'POST', body: JSON.stringify(body), headers: stepUpHeaders(totp) });
  }

  /** The exact approved rule text. The server refuses (409) unless the case lead approved it for the current evidence. */
  public async exportDetectionRule(caseId: string, ruleSha256: string, totp?: string): Promise<{ filename: string; sigma_yaml: string; rule_sha256: string }> {
    return this.request(`/api/v1/cases/${encodeURIComponent(caseId)}/detections/${encodeURIComponent(ruleSha256)}/export`, { headers: stepUpHeaders(totp) });
  }

  /** How the case verdict moved between stored investigation runs, and why. Read-only. */
  public async getVerdictHistory(caseId: string): Promise<{ schema: string; limit: number; runs: VerdictHistoryRun[] }> {
    return this.request(`/api/v1/cases/${encodeURIComponent(caseId)}/investigations/multisource/history`);
  }

  /** Which findings depend on which evidence source. Deterministic; nothing is stored. */
  public async stressTestCase(caseId: string): Promise<StressTestResult> {
    return this.request(`/api/v1/cases/${encodeURIComponent(caseId)}/investigations/multisource/stress-test`, { method: 'POST' });
  }

  /** Record the case lead's review (approve or reject) of the latest investigation. Lead only; bound to the fingerprint the reviewer saw. */
  public async reviewMultiSourceInvestigation(caseId: string, body: MultiSourceReviewRequest, totp?: string): Promise<MultiSourceReview> {
    return this.request<MultiSourceReview>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/investigations/multisource/review`,
      { method: 'POST', body: JSON.stringify(body), headers: stepUpHeaders(totp) }
    );
  }

  /** Released report for the latest investigation. The server refuses (409) unless the case lead approved this exact result. */
  public async exportMultiSourceReport(caseId: string, privacySafe = false, totp?: string): Promise<{ filename: string; markdown: string; evidence_fingerprint: string }> {
    return this.request(`/api/v1/cases/${encodeURIComponent(caseId)}/investigations/multisource/export${privacySafe ? '?privacy_safe=true' : ''}`,
      { headers: stepUpHeaders(totp) });
  }

  /** Import aisop.evidence/1 envelopes into a case. The server validates every record; malformed ones are quarantined. */
  public async importDomainEvidence(caseId: string, records: unknown[]): Promise<DomainImportResult> {
    return this.request<DomainImportResult>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/evidence/domain`,
      { method: 'POST', body: JSON.stringify({ records }) }
    );
  }

  public async getMultiSourceSection<T = Record<string, unknown>>(
    caseId: string,
    section: MultiSourceSectionName
  ): Promise<T> {
    return this.request<T>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/investigations/multisource/${section}`
    );
  }

  // ── Investigation & Reporting ────────────────────────────────────────────

  public async synthesizeCaseInvestigation(
    caseId: string,
    params: CaseInvestigationSynthesizeRequest = {},
    signal?: AbortSignal
  ): Promise<InvestigationValidationResult> {
    return this.request<InvestigationValidationResult>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/investigations/synthesize`,
      {
        method: 'POST',
        body: JSON.stringify(params),
        signal,
      }
    );
  }

  public async synthesizeCaseReports(
    caseId: string,
    params: CaseInvestigationSynthesizeRequest = {},
    signal?: AbortSignal
  ): Promise<InvestigationReportBundle> {
    return this.request<InvestigationReportBundle>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/reports/synthesize`,
      {
        method: 'POST',
        body: JSON.stringify(params),
        signal,
      }
    );
  }

  public async exportCaseReport(
    caseId: string,
    params: {
      format?: 'markdown' | 'json';
      view?: 'bundle' | 'executive' | 'technical' | 'detection';
    } = {}
  ): Promise<ReportExportResponse> {
    const query = new URLSearchParams();
    if (params.format) query.append('format', params.format);
    if (params.view) query.append('view', params.view);
    const queryString = query.toString();
    return this.request<ReportExportResponse>(
      `/api/v1/cases/${encodeURIComponent(caseId)}/reports/export${queryString ? `?${queryString}` : ''}`
    );
  }

  public async formatReport(payload: {
    validation_result: any;
    context?: any;
    case_id?: string;
  }): Promise<InvestigationReportBundle> {
    return this.request<InvestigationReportBundle>('/api/v1/reports/format', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
  }
}

export const api = new ApiClient();

