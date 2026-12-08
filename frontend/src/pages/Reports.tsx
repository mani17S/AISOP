/**
 * AISOP Investigation Reports Page.
 *
 * Owns case selection, authorized report orchestration, synthesis parameter configuration,
 * and lifecycle states (idle, synthesizing, rendered, error).
 *
 * Security Invariants:
 * - Backend is the sole authorization authority; case selection adheres to server-side filtering.
 * - Non-assigned case IDs return 404 (Anti-Enumeration Contract).
 * - Viewer role is visually indicated as read-only; synthesis triggers require Investigator/Lead.
 */

import React, { useState, useEffect, useCallback } from 'react';
import { api } from '../services/api';
import {
  CaseInvestigationSynthesizeRequest,
  CaseResponse,
  InvestigationReportBundle,
} from '../types';
import { useAuth } from '../contexts/AuthContext';
import { ReportViewer } from '../components/ReportViewer';
import { AI_EXPLANATION_TIMEOUT_MS, AiRunStatus, useElapsedSeconds } from '../components/MultiSourcePanel';
import { runWithDeadline } from '../utils/deadline';

interface ReportsPageProps {
  initialCaseId?: string | null;
  onSelectCase?: (caseId: string) => void;
}

export const Reports: React.FC<ReportsPageProps> = ({ initialCaseId }) => {
  const { canSynthesizeReports } = useAuth();

  // Case list state
  const [cases, setCases] = useState<CaseResponse[]>([]);
  const [loadingCases, setLoadingCases] = useState<boolean>(true);
  const [casesError, setCasesError] = useState<string | null>(null);

  // Selected case state
  const [selectedCaseId, setSelectedCaseId] = useState<string>(initialCaseId || '');
  const [selectedCase, setSelectedCase] = useState<CaseResponse | null>(null);

  // Report state
  const [reportBundle, setReportBundle] = useState<InvestigationReportBundle | null>(null);
  const [synthesizing, setSynthesizing] = useState<boolean>(false);
  const [reportError, setReportError] = useState<string | null>(null);
  const cancelRef = React.useRef<(() => void) | null>(null);
  const elapsed = useElapsedSeconds(synthesizing);

  // Optional synthesis filters
  const [showAdvanced, setShowAdvanced] = useState<boolean>(false);
  const [queryFilter, setQueryFilter] = useState<string>('');
  const [rootEventId, setRootEventId] = useState<string>('');
  const [timeWindowStart, setTimeWindowStart] = useState<string>('');
  const [timeWindowEnd, setTimeWindowEnd] = useState<string>('');

  // Fetch authorized cases for selector
  const fetchAuthorizedCases = useCallback(async () => {
    setLoadingCases(true);
    setCasesError(null);
    try {
      const res = await api.getCases({ limit: 50 });
      setCases(res.items);
      const firstCase = res.items[0];
      if (initialCaseId) {
        const found = res.items.find((c) => c.id === initialCaseId);
        if (found) {
          setSelectedCase(found);
          setSelectedCaseId(found.id);
        }
      } else if (firstCase && !selectedCaseId) {
        setSelectedCase(firstCase);
        setSelectedCaseId(firstCase.id);
      }
    } catch (err: any) {
      setCasesError(err.message || 'Failed to retrieve authorized cases.');
      setCases([]);
    } finally {
      setLoadingCases(false);
    }
  }, [initialCaseId, selectedCaseId]);

  useEffect(() => {
    fetchAuthorizedCases();
  }, [fetchAuthorizedCases]);

  // When selected case ID changes, update case details and reset current report bundle
  const handleCaseChange = (caseId: string) => {
    setSelectedCaseId(caseId);
    setReportBundle(null);
    setReportError(null);
    const found = cases.find((c) => c.id === caseId);
    setSelectedCase(found || null);
  };

  // Synthesize report bundle via backend endpoint
  const handleSynthesizeReport = async () => {
    if (!selectedCaseId) return;

    if (cancelRef.current) return; // a run is already active: never send a duplicate request
    setSynthesizing(true);
    setReportError(null);

    const payload: CaseInvestigationSynthesizeRequest = {};
    if (queryFilter.trim()) payload.query_filter = queryFilter.trim();
    if (rootEventId.trim()) payload.root_event_id = rootEventId.trim();
    if (timeWindowStart.trim()) payload.time_window_start = new Date(timeWindowStart).toISOString();
    if (timeWindowEnd.trim()) payload.time_window_end = new Date(timeWindowEnd).toISOString();

    const handle = runWithDeadline((signal) => api.synthesizeCaseReports(selectedCaseId, payload, signal), AI_EXPLANATION_TIMEOUT_MS);
    cancelRef.current = handle.cancel;
    const outcome = await handle.result;
    cancelRef.current = null;
    if (outcome.kind === 'done') {
      setReportBundle(outcome.value);
    } else if (outcome.kind === 'failed') {
      setReportError(outcome.message || 'Failed to synthesize investigation report. Check backend logs and case assignment.');
      setReportBundle(null);
    } else if (outcome.kind === 'timeout') {
      setReportError(`The local model did not answer within ${Math.round(AI_EXPLANATION_TIMEOUT_MS / 1000)} s, so the request was stopped. The server may still finish this run in the background. Use Retry to try again.`);
    } else {
      setReportError('Report synthesis was cancelled. Nothing was changed. Use Retry to start it again.');
    }
    setSynthesizing(false);
  };

  return (
    <div className="reports-page">
      {/* ── Top Bar: Case Selector & Controls ─────────────────────────── */}
      <div className="reports-control-panel">
        <div className="control-header">
          <div className="control-title-block">
            <h1 className="page-heading">Investigation Reports</h1>
            <p className="page-subheading">
              Grounded, role-tailored security synthesis from case-scoped evidence and threat intelligence.
            </p>
          </div>

          <div className="case-selector-group">
            <label className="selector-label">Case</label>
            <select
              className="select-input case-select"
              value={selectedCaseId}
              disabled={loadingCases || synthesizing}
              onChange={(e) => handleCaseChange(e.target.value)}
            >
              {cases.length === 0 && <option value="">No cases assigned to you</option>}
              {cases.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.case_number}: {c.title} ({c.severity.toUpperCase()})
                </option>
              ))}
            </select>
          </div>
        </div>

        {/* Selected Case Summary Strip */}
        {selectedCase && (
          <div className="case-context-strip">
            <div className="context-item">
              <span className="context-label">Case number:</span>
              <span className="context-value mono">{selectedCase.case_number}</span>
            </div>
            <div className="context-item">
              <span className="context-label">Severity:</span>
              <span className={`severity-tag ${selectedCase.severity}`}>
                {selectedCase.severity.toUpperCase()}
              </span>
            </div>
            <div className="context-item">
              <span className="context-label">Status:</span>
              <span className="status-tag">{selectedCase.status.toUpperCase()}</span>
            </div>
            <div className="context-item">
              <span className="context-label">Lead analyst:</span>
              <span className="context-value mono">{selectedCase.lead_analyst_username ?? selectedCase.lead_analyst_id}</span>
            </div>
            <div className="context-item actions-right">
              <button
                className="btn btn-secondary"
                style={{ fontSize: '12px', padding: '4px 10px' }}
                onClick={() => setShowAdvanced(!showAdvanced)}
              >
                {showAdvanced ? 'Hide Scope Filters' : 'Scope Filters'}
              </button>

              {canSynthesizeReports() ? (
                <button
                  className="btn btn-primary"
                  disabled={synthesizing || !selectedCaseId}
                  onClick={handleSynthesizeReport}
                >
                  {synthesizing ? 'Synthesizing...' : reportBundle ? 'Re-synthesize bundle' : 'Synthesize report'}
                </button>
              ) : (
                <span
                  className="badge-viewer-notice"
                  title="Auditors hold read-only permissions and cannot trigger AI synthesis"
                >
                  Read-Only Role
                </span>
              )}
            </div>
          </div>
        )}

        {/* Advanced Scope Filters Drawer */}
        {showAdvanced && (
          <div className="advanced-filters-drawer">
            <h4 className="drawer-title">Investigation Scope Parameters</h4>
            <div className="filters-grid">
              <div className="form-group">
                <label className="form-label" htmlFor="report-scope-query">Query Filter (Event Substring / Lucene):</label>
                <input
                  id="report-scope-query"
                  type="text"
                  className="input-field"
                  placeholder="e.g. event_type:process_creation OR powershell"
                  value={queryFilter}
                  onChange={(e) => setQueryFilter(e.target.value)}
                />
              </div>
              <div className="form-group">
                <label className="form-label" htmlFor="report-scope-root-event">Root Event Anchor UUID:</label>
                <input
                  id="report-scope-root-event"
                  type="text"
                  className="input-field mono"
                  placeholder="e.g. 550e8400-e29b-41d4-a716-446655440000"
                  value={rootEventId}
                  onChange={(e) => setRootEventId(e.target.value)}
                />
              </div>
              <div className="form-group">
                <label className="form-label" htmlFor="report-scope-start">Time Window Start (UTC):</label>
                <input
                  id="report-scope-start"
                  type="datetime-local"
                  className="input-field"
                  value={timeWindowStart}
                  onChange={(e) => setTimeWindowStart(e.target.value)}
                />
              </div>
              <div className="form-group">
                <label className="form-label" htmlFor="report-scope-end">Time Window End (UTC):</label>
                <input
                  id="report-scope-end"
                  type="datetime-local"
                  className="input-field"
                  value={timeWindowEnd}
                  onChange={(e) => setTimeWindowEnd(e.target.value)}
                />
              </div>
            </div>
          </div>
        )}
      </div>

      {/* ── Content View Area ─────────────────────────────────────────── */}
      <div className="reports-view-area">
        {casesError && (
          <div className="alert-box alert-error">
            <strong>Cases could not be loaded:</strong> {casesError}
          </div>
        )}

        {reportError && (
          <div className="alert-box alert-error" role="alert" style={{ display: 'block' }}>
            <strong>Report Synthesis Error:</strong> {reportError}{' '}
            {canSynthesizeReports() && (
              <button className="btn btn-secondary" disabled={synthesizing || !selectedCaseId} onClick={handleSynthesizeReport}>
                Retry
              </button>
            )}
          </div>
        )}

        {synthesizing && (
          <div className="synthesizing-state-card">
            <div className="spinner-animation" />
            <h3 className="loading-title">Synthesizing Role-Tailored Investigation Report</h3>
            <p className="loading-desc">
              Retrieving case-scoped evidence, querying local threat intelligence, assembling forensic context,
              and validating claims against cryptographic event hashes...
            </p>
            <AiRunStatus elapsed={elapsed} onCancel={() => cancelRef.current?.()} unchanged="No report is changed until it finishes." />          </div>
        )}

        {!synthesizing && reportBundle && (
          <ReportViewer
            bundle={reportBundle}
            caseId={selectedCaseId}
            caseNumber={selectedCase?.case_number}
            caseTitle={selectedCase?.title}
            onRefresh={canSynthesizeReports() ? handleSynthesizeReport : undefined}
          />
        )}

        {!synthesizing && !reportBundle && !reportError && selectedCase && (
          <div className="empty-report-card">
            <h3 className="empty-title">No Active Report Generated</h3>
            <p className="empty-text">
              Case <strong>{selectedCase.case_number}</strong> is selected with evidence telemetry linked. Click
              "Synthesize report" above to generate a grounded executive brief, technical timeline, and detection
              engineering observables.
            </p>
            {!canSynthesizeReports() && (
              <p className="empty-subtext">
                Your active role (Auditor/Viewer) can view reports once generated by an assigned Investigator or Lead.
              </p>
            )}
          </div>
        )}

        {!loadingCases && cases.length === 0 && (
          <div className="empty-report-card">
            <h3 className="empty-title">No cases assigned to you</h3>
            <p className="empty-text">
              You can open reports only for cases assigned to you. Ask a case lead to assign you, or create a case.
            </p>
          </div>
        )}
      </div>
    </div>
  );
};
