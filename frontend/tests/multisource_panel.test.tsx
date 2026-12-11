/**
 * AISOP Stage 4 - Multi-source Panel test suite (ADR-010).
 *
 * Verifies: verdicts cannot be mistaken for confirmed findings, reasons are shown, provenance and sources are shown,
 * claims are labelled by grounding, data-quality problems and stale evidence are visible, strict output escaping,
 * human-initiated start, and design-constitution compliance. Server-side rendering only (no network, no DOM).
 */

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, it } from 'node:test';
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { VerificationNote } from '../src/components/VerificationNote';
import { StressTest } from '../src/components/StressTest';
import { CaseVerdictSummary } from '../src/components/CaseVerdictSummary';
import { VerdictHistory, explainChange } from '../src/components/VerdictHistory';
import { DetectionRules, RuleReview } from '../src/components/DetectionRules';
import { AiExplanationStep, AiResultSection, AiRunStatus, aiStatusLabel, completionAnnouncement, fallbackExplanation,ClaimVerificationNote, MultiSourcePanel, MultiSourceResultView, PrioritySection, ReviewStep, VerdictBanner, formatElapsed, reviewText } from '../src/components/MultiSourcePanel';
import { runWithDeadline } from '../src/utils/deadline';
import { AuthProvider } from '../src/contexts/AuthContext';
import { EvidenceIntegrity } from '../src/components/EvidenceIntegrity';
import { AwaitingReview } from '../src/components/AwaitingReview';
import { ClaimVerification, ClaimVerificationOutcome, IncidentPriority, MultiSourceClaim, MultiSourceInvestigation, MultiSourceRationale, MultiSourceSufficiency } from '../src/types';

const suff = (verdict: 'sufficient' | 'limited' | 'insufficient', codes: string[] = []): MultiSourceSufficiency => ({
  verdict,
  rule_version: 'suff-v2',
  reason_codes: codes,
  reasons: codes.map((c) => ({ code: c, meaning: `meaning of ${c}` })),
  assessment_sha256: 'a'.repeat(64),
  abstain: verdict === 'insufficient',
  counts: { events: 3, evidence_units: 2, relevant: 2, attested: 2, corroborating: 0 },
  evidence_ids: [],
});

const data = (verdict: 'sufficient' | 'limited' | 'insufficient'): MultiSourceInvestigation => ({
  schema: 'multisource-v1',
  status: 'completed',
  created_at: '2026-11-12T10:00:00+00:00',
  use_llm: true,
  workflow_version: 'multi-source-v1',
  evidence_fingerprint: 'f'.repeat(64),
  counts: { incidents: 1 },
  sources: [{ source_type: 'windows_security', events: 3, distinct_raw_records: 3 }],
  rejected: [{ record_index: 4, reason: 'NO_ADAPTER', raw_sha256_prefix: 'abcdef123456' }],
  contradictions: [{ event_ids: ['e1', 'e2'], reason: 'OUTCOME_CONFLICT_WITHIN_2S' }],
  batch_sufficiency: null,
  batch_report_markdown: null,
  ledger: { head: 'b'.repeat(64), verified: true, steps: [] },
  incidents: [
    {
      incident_id: '11111111-2222-3333-4444-555555555555',
      severity: 'high',
      event_count: 3,
      first_seen: '2026-11-10T09:00:05+00:00',
      last_seen: '2026-11-10T09:02:40+00:00',
      hosts: ['ws-fin-07'],
      users: ['jdoe'],
      stages: ['credential-access'],
      escalated: false,
      link_counts: { strong: 1, specific: 2, weak: 5 },
      weakly_related: [],
      context_sha256: 'c'.repeat(64),
      sufficiency: suff(verdict, verdict === 'sufficient' ? [] : ['UNCORROBORATED_QUESTION']),
      timeline: [
        {
          position: 1, timestamp: '2026-11-10T09:00:05+00:00', source_type: 'windows_security', host: 'ws-fin-07', user: 'jdoe',
          title: '<script>alert(1)</script> Failed Logon', stage: 'credential-access', severity: 'high', outcome: 'failure',
          raw_sha256_prefix: '36c9fd2b3d5a', membership: 'weak_context', duplicates_collapsed: 2, event_id: 'e1', contradicts: ['e2'],
        },
      ],
      links: [{ strength: 'specific', clusters: [0, 1], entities: [['ip', '185.220.101.4']] }],
      weak_link_count: 5,
      mitre: [{
        technique_id: 'T1110', technique_name: 'Brute Force', tactics: ['credential-access'], rule_id: 'MAP-T1110-REPEATED-FAILED-LOGON',
        independent_evidence_count: 3, vendor_asserted: true, limitation: 'Cannot distinguish brute force from a misconfigured service.',
        evidence_event_ids: [],
      }],
      asserted_only: ['T1071'],
      llm_status: 'validated',
      llm: {
        decision: 'pass', is_valid: true, summary: 'Scripted summary.', grounding_score: 0.5,
        claims: [
          { claim_id: 'c1', text: 'Three failed logons occurred.', category: 'observed_fact', grounding: 'validated_reference', confidence: 0.9, supporting_event_ids: ['e1'] },
          { claim_id: 'c2', text: 'This may be a coordinated attack.', category: 'inference', grounding: 'analyst_review_required', confidence: 0.3, supporting_event_ids: ['e1'] },
          { claim_id: 'c3', text: 'A second host was compromised.', category: 'inference', grounding: 'unsupported', confidence: 0, supporting_event_ids: [] },
        ],
        uncertainty_and_data_gaps: ['EVIDENCE_SUFFICIENCY[suff-v2]=LIMITED: UNCORROBORATED_QUESTION'],
        violations: [],
      },
      report_markdown: '# Incident report\n<b>not html</b>',
    },
  ],
});

const render = (el: React.ReactElement) => renderToStaticMarkup(<AuthProvider>{el}</AuthProvider>);

describe('Multi-source panel', () => {
  it('shows LIMITED prominently with reasons and a not-confirmed warning', () => {
    const html = render(<MultiSourceResultView data={data('limited')} />);
    assert.ok(html.includes('Evidence sufficiency: LIMITED'));
    assert.ok(html.includes('NOT confirmed conclusions'));
    assert.ok(html.includes('UNCORROBORATED_QUESTION') && html.includes('meaning of UNCORROBORATED_QUESTION'));
    assert.ok(html.includes('role="group" aria-label="Evidence sufficiency verdict LIMITED"'));
  });

  it('WCAG 4.1.3: per-incident verdict banners and rationale notes are not live regions (no mass announcement)', () => {
    const banner = renderToStaticMarkup(<VerdictBanner s={withRationale(rationale({ completeness: 'partial', trace_error: 'RuntimeError', truncated: { units: true } }))} />);
    assert.ok(banner.includes('This rationale is partial') && banner.includes('Some lists were shortened'));
    assert.ok(!banner.includes('role="status"') && !banner.includes('aria-live'));
    assert.ok(!render(<MultiSourceResultView data={data('limited')} />).includes('role="status"'));
  });

  it('completion announcement is one line built only from the returned verdicts', () => {
    assert.strictEqual(completionAnnouncement(data('limited')), 'Investigation complete: LIMITED.');
    const two = data('sufficient');
    two.incidents = [two.incidents[0], { ...two.incidents[0], incident_id: 'x', sufficiency: suff('insufficient') }, { ...two.incidents[0], incident_id: 'y' }];
    assert.strictEqual(completionAnnouncement(two), 'Investigation complete: 3 incidents, 2 SUFFICIENT, 1 INSUFFICIENT.');
    assert.strictEqual(completionAnnouncement({ ...data('sufficient'), incidents: [], batch_sufficiency: suff('insufficient') }), 'Investigation complete: INSUFFICIENT. No incident could be formed.');
  });

  it('shows INSUFFICIENT as no conclusion and SUFFICIENT without the warning', () => {
    assert.ok(renderToStaticMarkup(<VerdictBanner s={suff('insufficient', ['NO_EVIDENCE'])} />).includes('No AI analysis was run and no conclusion is offered'));
    const ok = renderToStaticMarkup(<VerdictBanner s={suff('sufficient')} />);
    assert.ok(ok.includes('SUFFICIENT') && !ok.includes('NOT confirmed'));
  });

  it('shows sources, provenance prefixes, link strengths, ATT&CK rules with limitations and asserted-only techniques', () => {
    const html = render(<MultiSourceResultView data={data('limited')} />);
    assert.ok(html.includes('windows_security') && html.includes('36c9fd2b3d5a'));
    assert.ok(html.includes('Strong: 1, specific: 2, weak: 5') && html.includes('ip=185.220.101.4'));
    assert.ok(html.includes('MAP-T1110-REPEATED-FAILED-LOGON') && html.includes('misconfigured service'));
    assert.ok(html.includes('T1071') && html.includes('NOT derived by any rule'));
    assert.ok(html.includes('context, not corroboration') && html.includes('2 duplicate record(s) collapsed') && html.includes('Contradicted by another record'));
  });

  it('labels claims by grounding: only validated observed facts are evidence-supported', () => {
    const html = render(<MultiSourceResultView data={data('limited')} />);
    assert.ok(html.includes('Cited and text-screened (legacy grounding)</strong>: Three failed logons occurred.'));
    assert.ok(html.includes('Inference (analyst review required)</strong>: This may be a coordinated attack.'));
    assert.ok(html.includes('Unsupported (indeterminate)</strong>: A second host was compromised.'));
    assert.ok(html.includes('EVIDENCE_SUFFICIENCY[suff-v2]=LIMITED'));
  });

  it('lists data-quality problems and stale evidence', () => {
    const html = render(<MultiSourceResultView data={data('limited')} stale />);
    assert.ok(html.includes('NO_ADAPTER') && html.includes('OUTCOME_CONFLICT_WITHIN_2S'));
    assert.ok(html.includes('results below are out of date'));
  });

  it('escapes evidence and report text (no markup injection)', () => {
    const html = render(<MultiSourceResultView data={data('limited')} />);
    assert.ok(!html.includes('<script>alert(1)</script>') && html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(!html.includes('<b>not html</b>') && html.includes('&lt;b&gt;not html&lt;/b&gt;'));
  });

  it('is human-initiated: the empty state asks the analyst to start and no AI option is offered without the role', () => {
    const html = render(<MultiSourcePanel caseId="11111111-1111-1111-1111-111111111111" initialResult={null} />);
    assert.ok(html.includes('Start multi-source investigation'));
    assert.ok(html.includes('Nothing here executes a response or containment action'));
  });

  it('renders a re-run action when a result exists', () => {
    const html = render(<MultiSourcePanel caseId="11111111-1111-1111-1111-111111111111" initialResult={data('sufficient')} />);
    assert.ok(html.includes('Re-run multi-source investigation') && html.includes('Force a new run'));
  });

  it('discloses a truncated stored result instead of presenting it as complete', () => {
    const d = { ...data('limited'), truncation: { incidents_total: 40, incidents_listed: 25, rejected_total: 900, rejected_listed: 200, contradictions_total: 0, contradictions_listed: 0 } };
    const html = render(<MultiSourceResultView data={d} />);
    assert.ok(html.includes('Stored result is truncated') && html.includes('25 of 40 incidents') && html.includes('200 of 900 rejected records'));
    assert.ok(!render(<MultiSourceResultView data={data('limited')} />).includes('Stored result is truncated'));
  });

  it('shows new rejection reasons verbatim as codes, never as free text', () => {
    const d = data('limited');
    d.rejected = [{ record_index: 1, reason: 'TIMESTAMP_MISSING_OR_INVALID', raw_sha256_prefix: 'abc' }, { record_index: 2, reason: 'RECORD_TOO_DEEP', raw_sha256_prefix: '000' }];
    const html = render(<MultiSourceResultView data={d} />);
    assert.ok(html.includes('TIMESTAMP_MISSING_OR_INVALID') && html.includes('RECORD_TOO_DEEP'));
  });

  it('does not hide API failures as an empty state (source check of the load path)', () => {
    const src = readFileSync(new URL('../src/components/MultiSourcePanel.tsx', import.meta.url), 'utf8');
    // Phase 2.3: classified by the stable error kind, no longer by message text (behaviour is tested in dom_accessibility.test.tsx).
    assert.ok(/kind === 'not_found'/.test(src) && /setError\(msg\)/.test(src) && !/not found\/i\.test/.test(src));
  });

  it('does not describe an AI analysis skipped by the per-run limit as "not requested"', () => {
    const d = data('limited');
    d.incidents[0] = { ...d.incidents[0], llm: null, llm_status: 'skipped:llm_incident_limit' };
    const html = render(<MultiSourceResultView data={d} />);
    assert.ok(html.includes('per-run limit on AI analyses') && !html.includes('Not requested. Everything above'));
  });

  it('complies with the design constitution (no innerHTML, no emoji, no pill buttons)', () => {
    const src = readFileSync(new URL('../src/components/MultiSourcePanel.tsx', import.meta.url), 'utf8');
    assert.ok(!/dangerouslySetInnerHTML\s*=/.test(src));
    assert.ok(!/[\u{1F300}-\u{1FAFF}\u{2600}-\u{27BF}]/u.test(src));
    assert.ok(!/borderRadius:\s*'(9|[1-9][0-9])+px'/.test(src.replace(/borderRadius: '6px'/g, '')));
  });

  // ── Sprint 1: analyst-visible suff-v4 rationale (current record-level semantics only) ──────────────────────────────
  const U1 = '11111111-aaaa-bbbb-cccc-000000000001';
  const U2 = '22222222-aaaa-bbbb-cccc-000000000002';
  const U3 = '33333333-aaaa-bbbb-cccc-000000000003';
  const rationale = (over: Partial<MultiSourceRationale> = {}): MultiSourceRationale => ({
    schema: 'suff-rationale-v1',
    rule_version: 'suff-v4',
    completeness: 'complete',
    independence_notion: 'record_level',
    digest_check: 'format_only',
    entity_values: 'withheld',
    status: { verdict: 'sufficient', meaning: 'Under the current record-level rule at least one different evidence unit corroborates the anchor.', model_call_permitted: true, llm_status: 'not_requested', deterministic_report_available: true },
    anchor: { event_id: U1, status: 'used', pairwise_without_anchor: false },
    units: [
      { unit: U1, members: [U1, U3], attested_digest_format: true, relevant: true, role: 'anchor' },
      { unit: U2, members: [U2], attested_digest_format: true, relevant: true, role: 'corroborating' },
    ],
    collapsed: [{ into: U1, duplicate: U3, basis: ['same_content', 'near_duplicate_within_window'], direct: true }],
    corroboration: [{ kind: 'corroborating', unit_a: U2, unit_b: U1, shared_entities: [{ type: 'domain', strength: 'specific' }], tests: { different_observation_class: true } }],
    exclusions: [{ unit: U3, reason: 'weak_link_only' }],
    findings: [{ code: 'DUPLICATE_EVIDENCE_COLLAPSED', qualifier: null, effect: 'disclosure', evidence_ids: [U3] }],
    contradictions: [],
    truncated: { units: false },
    limitations: [
      'Distinct evidence units are distinct records under the current rule. They are not proof of independent sensors or sources.',
      "'Digest attested' means a stored digest is present and well formed. The record content is not re-hashed, so this is not authenticity.",
    ],
    ...over,
  });
  const withRationale = (r?: MultiSourceRationale, verdict: 'sufficient' | 'limited' | 'insufficient' = 'sufficient') => ({ ...suff(verdict), rationale: r });

  it('shows status, anchor, units, duplicate basis, pairs by type and strength, and findings', () => {
    const html = renderToStaticMarkup(<VerdictBanner s={withRationale(rationale())} />);
    assert.ok(html.includes('Why this result? Evidence sufficiency rationale') && html.includes('aria-label="Evidence sufficiency rationale"'));
    assert.ok(html.includes('An anchor event was selected and used.') && html.includes('11111111'));
    assert.ok(html.includes('Evidence units considered (2)') && html.includes('well formed') && html.includes('corroborating'));
    assert.ok(html.includes('same identity and content; same identity and entities within 2 seconds'));
    assert.ok(html.includes('Corroborating under the current rule') && html.includes('domain (specific)'));
    assert.ok(html.includes('Units not counted toward corroboration (1)') && html.includes('related only by host, user, internal address or process name'));
    assert.ok(html.includes('DUPLICATE_EVIDENCE_COLLAPSED'));
  });

  it('separates model-call eligibility from deterministic report availability', () => {
    const blocked = rationale({ status: { verdict: 'insufficient', meaning: 'The model call is blocked.', model_call_permitted: false, llm_status: 'abstained', deterministic_report_available: true } });
    const html = renderToStaticMarkup(<VerdictBanner s={withRationale(blocked, 'insufficient')} />);
    assert.ok(html.includes('Model call: blocked by the check') && html.includes('Deterministic report: available'));
    assert.ok(html.includes('The deterministic report is still produced.') && html.includes('No AI analysis was run and no conclusion is offered'));
    assert.ok(!html.includes('Deterministic report: not available'));
  });

  it('explains absent, dropped and missing anchors without implying an anchor was used', () => {
    const none = renderToStaticMarkup(<VerdictBanner s={withRationale(rationale({ anchor: { event_id: null, status: 'none', pairwise_without_anchor: true } }))} />);
    assert.ok(none.includes('No anchor event was supplied') && none.includes('any two attested, specifically linked evidence units') && !none.includes('was selected and used'));
    const dropped = renderToStaticMarkup(<VerdictBanner s={withRationale(rationale({ anchor: { event_id: U1, status: 'dropped_temporal_anomaly', pairwise_without_anchor: true } }))} />);
    assert.ok(dropped.includes('dropped') && !dropped.includes('was selected and used'));
    const absent = renderToStaticMarkup(<VerdictBanner s={withRationale(rationale({ anchor: { event_id: U1, status: 'absent_from_evidence', pairwise_without_anchor: true } }))} />);
    assert.ok(absent.includes('is not part of the evidence'));
  });

  it('has meaningful empty, partial and absent states', () => {
    assert.ok(renderToStaticMarkup(<VerdictBanner s={withRationale(undefined)} />).includes('Rationale not recorded for this run'));
    const partial = renderToStaticMarkup(<VerdictBanner s={withRationale(rationale({ completeness: 'partial', trace_error: 'RuntimeError' }))} />);
    assert.ok(partial.includes('partial') && partial.includes('The verdict above is unaffected') && partial.includes('RuntimeError'));
    const empty = renderToStaticMarkup(<VerdictBanner s={withRationale(rationale({ units: [], collapsed: [], corroboration: [], exclusions: [], findings: [] }))} />);
    assert.ok(empty.includes('No evidence units were evaluated.') && empty.includes('No records were collapsed.') && empty.includes('No pair of evidence units shared a qualifying entity.'));
    const cut = renderToStaticMarkup(<VerdictBanner s={withRationale(rationale({ truncated: { units: true, collapsed: true } }))} />);
    assert.ok(cut.includes('Some lists were shortened') && cut.includes('units, collapsed'));
  });

  it('never renders entity values, even if a response carried an extra value field', () => {
    const leaky = rationale({ corroboration: [{ kind: 'corroborating', unit_a: U2, unit_b: U1, tests: {}, shared_entities: [{ type: 'domain', strength: 'specific', value: 'c2.badcdn.example' } as never] }] });
    const html = renderToStaticMarkup(<VerdictBanner s={withRationale(leaky)} />);
    assert.ok(html.includes('domain (specific)') && !html.includes('c2.badcdn.example'));
    assert.ok(html.includes('Shared entity values are not shown to any role'));
  });

  it('no longer claims verified provenance, independent sensors or authenticity', () => {
    const html = render(<MultiSourceResultView data={data('sufficient')} />) + renderToStaticMarkup(<VerdictBanner s={withRationale(rationale())} />);
    const lower = html.toLowerCase();
    for (const bad of ['verified provenance', 'independently corroborating', 'cryptographic', 'authentic sensor', 'trusted sensor', 'verifiable']) {
      assert.ok(!lower.includes(bad), `forbidden wording present: ${bad}`);
    }
    assert.ok(html.includes('digest format checked') && html.includes('corroborating units (record-level rule)'));
    assert.ok(html.includes('not proof of independent sensors') && html.includes('this is not authenticity'));
    const src = readFileSync(new URL('../src/components/MultiSourcePanel.tsx', import.meta.url), 'utf8');
    assert.ok(!/verified provenance/i.test(src));
  });

  it('keeps the rationale keyboard operable and labelled (native disclosure, table caption and column scope)', () => {
    const html = renderToStaticMarkup(<VerdictBanner s={withRationale(rationale())} />);
    assert.ok(/<details[^>]*><summary[^>]*>Why this result\?/.test(html));
    assert.ok(html.includes('<caption') && html.includes('scope="col"'));
    assert.ok(!html.includes('tabindex="-1"') && !html.includes('onclick'));
  });
  it('shows claim verification as text, scoped to listed assertions, with legacy claims marked not machine-verifiable', () => {
    const base: MultiSourceClaim = { claim_id: 'c1', text: 'x', category: 'observed_fact', grounding: 'validated_reference', confidence: 0.5, supporting_event_ids: [] };
    const legacy = renderToStaticMarkup(<ClaimVerificationNote claim={base} />);
    assert.ok(legacy.includes('Not machine-checkable') && legacy.includes('not analyst-confirmed'));
    const verified = renderToStaticMarkup(
      <ClaimVerificationNote
        claim={{
          ...base,
          verification: {
            schema_version: 'claim-verification-v1', outcome: 'contradicted', reason: 'ASSERTION_CONTRADICTED', assertions_total: 2, assertions_evaluated: 2,
            assertions_truncated: false, applies_to: 'listed_assertions_only',
            results: [{ index: 0, kind: 'event_field', outcome: 'contradicted', reason: 'VALUE_DIFFERS', values_withheld: true }],
          },
        }}
      />,
    );
    assert.ok(verified.includes('Listed assertions contradicted by cited evidence') && verified.includes('listed assertion'));
    assert.ok(verified.includes('not the whole sentence') && verified.includes('Values withheld for privacy') && /<details/.test(verified));
    assert.ok(verified.includes('Why this result?') && !verified.includes('Expected '));
  });

  it('replaces the old Evidence-supported label with an accurate legacy-grounding label and renders verification for each AI claim', () => {
    const html = render(<MultiSourceResultView data={data('limited')} />);
    assert.ok(html.includes('Cited and text-screened (legacy grounding)</strong>: Three failed logons occurred.'));
    assert.ok(html.includes('Verification: Not machine-checkable'));
    assert.ok(!html.includes('Evidence-supported'), 'the ambiguous label must be gone');
    assert.ok(html.includes('not a check of the claim&#x27;s assertions and not analyst confirmation') || html.includes("not a check of the claim's assertions"));
  });

  it('presents each of the four outcomes in text with bounded wording, and escapes untrusted strings', () => {
    const mk = (outcome: ClaimVerificationOutcome, reason = 'R'): ClaimVerification => ({
      schema_version: 'claim-verification-v1', outcome, reason, assertions_total: 1, assertions_evaluated: 1, assertions_truncated: false,
      applies_to: 'listed_assertions_only', results: [{ index: 0, kind: 'event_field', outcome, reason, values_withheld: false, expected: 'a', observed: 'b' }],
    });
    const want: Record<string, string> = {
      supported: 'Listed assertions supported by cited evidence', contradicted: 'Listed assertions contradicted by cited evidence',
      insufficient_evidence: 'Insufficient evidence to check listed assertions', not_verifiable: 'Not machine-checkable',
    };
    for (const o of Object.keys(want) as ClaimVerificationOutcome[]) {
      const html = renderToStaticMarkup(<VerificationNote verification={mk(o)} />);
      assert.ok(html.includes(`Verification: ${want[o]}`) && html.includes('not the whole sentence') && html.includes('not analyst-confirmed'));
      assert.ok(!/confirmed (incident|attack)|verified attack|compromise/i.test(html));
    }
    const hostile = renderToStaticMarkup(<VerificationNote verification={mk('supported', '<img src=x onerror=alert(1)>')} />);
    assert.ok(!hostile.includes('<img') && hostile.includes('&lt;img'));
    assert.ok(renderToStaticMarkup(<VerificationNote unavailable />).includes('not included in this view'));
  });
  it('says plainly when AI assistance is disabled or unavailable and that the deterministic result is complete', () => {
    const base = data('limited');
    const withStatus = (llm_status: string): MultiSourceInvestigation => ({ ...base, incidents: base.incidents.map((i) => ({ ...i, llm_status })) });
    const off = render(<MultiSourceResultView data={withStatus('disabled')} />);
    assert.ok(off.includes('AI assistance is disabled by configuration') && off.includes('not AI output') && off.includes('complete and independent of AI'));
    const down = render(<MultiSourceResultView data={withStatus('fallback:LLMConnectionError')} />);
    assert.ok(down.includes('AI assistance was unavailable for this run') && !down.includes('disabled by configuration'));
    assert.ok(!render(<MultiSourceResultView data={withStatus('validated')} />).includes('AI assistance was unavailable'));
  });
});

describe('AI explanation step (optional, on demand, never blocks the deterministic result)', () => {
  it('is a separate explicit action, idle by default, and says the result above is complete without it', () => {
    const html = render(<AiExplanationStep caseId="c1" onResult={() => {}} />);
    assert.ok(html.includes('AI explanation (optional)'));
    assert.match(html, /Run AI explanation/);
    assert.match(html, /complete without it/);
    assert.ok(!html.includes('Cancel'));                       // no cancel button until a run is in progress
    assert.ok(!html.includes('running'));
  });
  it('offers a re-run after an AI run and can be disabled while the deterministic run is busy', () => {
    const again = render(<AiExplanationStep caseId="c1" alreadyRun onResult={() => {}} />);
    assert.match(again, /Run AI explanation again/);
    const disabled = render(<AiExplanationStep caseId="c1" disabled onResult={() => {}} />);
    assert.match(disabled, /disabled=""/);
  });
  it('makes no speed claim and uses no em dash', () => {
    const html = render(<AiExplanationStep caseId="c1" onResult={() => {}} />);
    assert.ok(!/fast|quick|seconds? to|instant/i.test(html));
    assert.ok(!html.includes('—'));
  });
  it('the live panel no longer has the combined "also run AI" checkbox that made the investigation wait for the model', () => {
    const src = readFileSync(new URL('../src/components/MultiSourcePanel.tsx', import.meta.url), 'utf8');
    assert.ok(!src.includes('Also run AI-assisted analysis'));
    assert.match(src, /use_llm: false, force/);                 // the deterministic start always requests the model off
  });
});

describe('AI run is honest about time and keeps the deterministic result visible', () => {
  const noAi = (): MultiSourceInvestigation => ({ ...data('sufficient'), use_llm: false, incidents: data('sufficient').incidents.map((i) => ({ ...i, llm: null, llm_status: 'not_requested' })) });
  const withStatus = (status: string): MultiSourceInvestigation => {
    const d = data('sufficient');
    return { ...d, incidents: d.incidents.map((i) => ({ ...i, llm_status: status })) };
  };

  it('running status uses real elapsed time only: fixed wording, a timer, a Cancel, no percentage or progress bar', () => {
    const html = render(<AiRunStatus elapsed={75} onCancel={() => {}} />);
    assert.ok(html.includes('Local model running, this can take over a minute'));
    assert.ok(html.includes('role="status"') && html.includes('aria-live="polite"'));
    const quiet = render(<AiRunStatus elapsed={75} onCancel={() => {}} live={false} />);
    assert.ok(quiet.includes('Local model running') && !quiet.includes('role="status"') && !quiet.includes('aria-live="polite"'));
    assert.ok(html.includes('role="timer"') && html.includes('aria-live="off"') && html.includes('Elapsed 1:15'));
    assert.ok(html.includes('Cancel'));
    assert.ok(!html.includes('%') && !html.includes('<progress') && !html.includes('role="progressbar"'));
    assert.strictEqual(formatElapsed(0), '0:00');
    assert.strictEqual(formatElapsed(61), '1:01');
  });

  it('the AI step asks for use_llm and force only on the analyst click, and disables other buttons while running', () => {
    const src = readFileSync(new URL('../src/components/MultiSourcePanel.tsx', import.meta.url), 'utf8');
    assert.match(src, /use_llm: true, force: true/);
    assert.match(src, /disabled=\{busy \|\| aiRunning \|\| caseClosed\}/);          // start button
    assert.match(src, /if \(cancelRef\.current\) return;/);                       // no duplicate request while active
    const html = render(<AiExplanationStep caseId="c1" onResult={() => {}} />);
    assert.ok(!html.includes('Local model running'));                              // not started automatically
  });

  it('cancel aborts the request (AbortController) and reports cancelled, so the deterministic result is kept', async () => {
    let aborted = false;
    const handle = runWithDeadline(
      (signal) => new Promise<never>((_, reject) => signal.addEventListener('abort', () => { aborted = true; reject(new Error('aborted')); })),
      60_000,
    );
    handle.cancel();
    const outcome = await handle.result;
    assert.strictEqual(outcome.kind, 'cancelled');
    assert.ok(aborted);
  });

  it('timeout, cancel and failure each say what happened, keep the deterministic result and offer a way to run again', () => {
    const timeout = render(<AiExplanationStep caseId="c1" onResult={() => {}} initialState={{ kind: 'timeout' }} />);
    assert.ok(timeout.includes('AI timed out') && timeout.includes('deterministic result is unchanged') && timeout.includes('Retry AI explanation'));
    const failed = render(<AiExplanationStep caseId="c1" onResult={() => {}} initialState={{ kind: 'failed', message: 'The server could not be reached.' }} />);
    assert.ok(failed.includes('could not be completed (The server could not be reached.)') && failed.includes('role="alert"') && failed.includes('Retry AI explanation'));
    assert.match(timeout, /<div role="status"><p[^>]*>AI timed out/);              // inside the step's persistent live region
    assert.ok(render(<AiExplanationStep caseId="c1" onResult={() => {}} />).includes('<div role="status"></div>')); // mounted empty before any run
    const cancelled = render(<AiExplanationStep caseId="c1" onResult={() => {}} initialState={{ kind: 'cancelled' }} />);
    assert.ok(cancelled.includes('AI explanation cancelled') && cancelled.includes('deterministic result is unchanged') && cancelled.includes('Run AI explanation'));
  });

  it('the AI result is a separate section labelled as not observed evidence', () => {
    const html = render(<AiResultSection data={withStatus('validated')} />);
    assert.ok(html.includes('AI-generated, not observed evidence'));
    assert.ok(html.includes('is not') && html.includes('Scripted summary.'));
    assert.ok(!html.includes('Evidence timeline'));                                // none of the deterministic view is repeated
  });

  it('shows the fallback reason in plain words when the backend fell back', () => {
    const html = render(<AiResultSection data={withStatus('fallback:LLMConnectionError')} />);
    assert.ok(html.includes('AI-generated, not observed evidence'));
    assert.ok(html.includes('AI assistance was unavailable for this run') && html.includes('No AI result was generated'));
    assert.ok(html.includes('fallback:LLMConnectionError'));
  });

  it('explains each fallback reason calmly, including a guardrail rejection for suspected prompt injection', () => {
    const injected = fallbackExplanation('fallback:GuardrailRejected', ['SEC-GR-PROMPT-INJECTION-SUSPECTED']);
    assert.strictEqual(injected.headline, 'AI explanation withheld.');
    assert.ok(injected.detail.includes('text that looks addressed to an AI model') && injected.detail.includes('deterministic report is shown'));
    const ungrounded = fallbackExplanation('fallback:GuardrailRejected', ['SEC-GR-UNGROUNDED-NARRATIVE']);
    assert.ok(ungrounded.detail.includes('did not pass the evidence checks') && !ungrounded.detail.includes('addressed to an AI model'));
    assert.ok(fallbackExplanation('fallback:LLMTimeoutError').detail.includes('did not answer in time'));
    assert.ok(fallbackExplanation('fallback:ResponseParsingError').detail.includes('could not be read'));
    const other = fallbackExplanation('fallback:SomethingNew');
    assert.strictEqual(other.headline, 'AI assistance was unavailable for this run.');
    for (const s of ['fallback:GuardrailRejected', 'fallback:LLMTimeoutError', 'fallback:ResponseParsingError', 'fallback:SomethingNew']) {
      const f = fallbackExplanation(s, ['SEC-GR-PROMPT-INJECTION-SUSPECTED']);
      assert.ok(!/attack|danger|malicious|warning|!/i.test(f.headline + f.detail), s);   // calm wording
    }
    const d = withStatus('fallback:GuardrailRejected');
    d.incidents[0] = { ...d.incidents[0], llm: { ...d.incidents[0].llm!, violations: ['SEC-GR-PROMPT-INJECTION-SUSPECTED'] } };
    const html = render(<AiResultSection data={d} />);
    assert.ok(html.includes('AI explanation withheld.') && html.includes('looks addressed to an AI model') && !html.includes('AI assistance was unavailable'));
    assert.strictEqual(aiStatusLabel('fallback:GuardrailRejected'), 'AI explanation withheld, deterministic report shown');
    assert.strictEqual(aiStatusLabel('validated'), 'AI answer checked and shown');
    assert.strictEqual(aiStatusLabel('disabled'), 'AI disabled by configuration');
    assert.strictEqual(aiStatusLabel('abstained'), 'AI not run, evidence insufficient');
    assert.strictEqual(aiStatusLabel('fallback:Other'), 'AI assistance was unavailable for this run, deterministic report shown');
  });

  it('labels the stored deterministic result as the deterministic analysis', () => {
    const html = render(<MultiSourcePanel caseId="11111111-1111-1111-1111-111111111111" initialResult={noAi()} />);
    assert.ok(html.includes('Deterministic analysis') && html.includes('without a language model'));
    assert.ok(!html.includes('AI-generated, not observed evidence'));              // no AI section until an AI run finishes
    const stored = render(<MultiSourcePanel caseId="11111111-1111-1111-1111-111111111111" initialResult={data('sufficient')} />);
    assert.ok(stored.includes('Stored investigation (includes an AI-assisted analysis)'));
  });

  it('new copy has no em dash', () => {
    const src = readFileSync(new URL('../src/components/MultiSourcePanel.tsx', import.meta.url), 'utf8');
    const added = src.slice(src.indexOf('export const useElapsedSeconds'));
    assert.ok(!added.includes('—'));
  });
});

describe('an investigation loaded from storage (status section) has no batch contradictions field', () => {
  it('renders without throwing when contradictions or rejected are absent (regression: opening the Multi-source tab crashed the view)', () => {
    const stored = { ...data('limited') } as Partial<MultiSourceInvestigation>;
    delete stored.contradictions;
    const html = render(<MultiSourceResultView data={stored as MultiSourceInvestigation} />);
    assert.ok(html.includes('LIMITED'));
    delete stored.rejected;
    assert.doesNotThrow(() => render(<MultiSourceResultView data={stored as MultiSourceInvestigation} />));
  });
});

describe('lead review (human approval record)', () => {
  const rev = (state: 'not_reviewed' | 'approved' | 'rejected' | 'stale', note: string | null = null) => ({
    state, decision: state === 'approved' || state === 'rejected' ? state : null, reviewed_by: state === 'not_reviewed' ? null : 'lead_one',
    reviewed_at: state === 'not_reviewed' ? null : '2026-11-21T10:00:00Z', note,
  });
  const show = (r: ReturnType<typeof rev>, canReview = true, caseClosed = false) =>
    render(<ReviewStep caseId="c1" fingerprint={'a'.repeat(64)} investigationId="run-1" canReview={canReview} caseClosed={caseClosed} initialReview={r} />);

  it('says plainly what the state is, by word and not by colour', () => {
    assert.ok(show(rev('not_reviewed')).includes('Not reviewed.'));
    assert.ok(show(rev('approved')).includes('Approved by lead_one at 2026-11-21T10:00:00Z.'));
    assert.ok(show(rev('rejected')).includes('Rejected by lead_one'));
    assert.ok(show(rev('stale')).includes('earlier review no longer applies'));
  });
  it('offers the decision buttons only to a lead on an open case', () => {
    assert.ok(show(rev('not_reviewed')).includes('Approve this result'));
    assert.ok(!show(rev('not_reviewed'), false).includes('Approve this result'));
    assert.ok(show(rev('not_reviewed'), false).includes('Only the case lead can record a review.'));
    assert.ok(!show(rev('approved'), true, true).includes('Approve this result'));
  });
  it('shows the reviewer note escaped and states that a review changes nothing', () => {
    const html = show(rev('approved', '<script>alert(1)</script>'));
    assert.ok(!html.includes('<script>'));
    assert.ok(html.includes('&lt;script&gt;'));
    assert.ok(html.includes('does not change the investigation or the evidence'));
  });
  it('offers the report download only for an approved result', () => {
    assert.ok(show(rev('approved')).includes('Download approved report'));
    for (const s of ['not_reviewed', 'rejected', 'stale'] as const) {
      const html = show(rev(s));
      assert.ok(!html.includes('Download approved report'), s);
      assert.ok(html.includes('only after the case lead approves'), s);
    }
  });
  it('uses no em dash and no stale wording for a loading state', () => {
    for (const r of ['not_reviewed', 'approved', 'rejected', 'stale'] as const) assert.ok(!reviewText(rev(r)).includes('—'));
    assert.strictEqual(reviewText(null), 'Loading the review state.');
  });
});

describe('Conclusion stress test', () => {
  const result = {
    baseline: { incidents: 1, verdict: 'sufficient', techniques: ['T1621', 'T9999'] },
    findings: [
      { technique_id: 'T1621', technique_name: 'MFA Request Generation', depends_on: ['idp'], lost_with_pairs: [], support: { records: 1, sources: ['idp'] } },
      { technique_id: 'T9999', technique_name: '<img src=x>', depends_on: [], lost_with_pairs: [], support: { records: 4, sources: ['a', 'b'] } },
      { technique_id: 'T8888', technique_name: 'Paired', depends_on: [], lost_with_pairs: [['a', 'b']], support: { records: 2, sources: ['a', 'b'] } },
    ],
    without: [
      { source: 'idp', records_removed: 6, incidents: 1, verdict: 'limited', change: 'lower' as const, reasons_removed: [], lost: ['T1621'], gained: [] },
      { source: 'noisy', records_removed: 1, incidents: 2, verdict: 'sufficient', change: 'higher' as const, reasons_removed: ['X'], lost: [], gained: ['T7777'] },
    ],
    records_not_tested: 2,
    limitation: 'Each run removes one source.',
    pairs: { tested: true, reason: null },
  };

  it('shows what each finding depends on, the verdict without each source, and the limitation', () => {
    const html = renderToStaticMarkup(<StressTest caseId="c" initialResult={result} />);
    for (const text of ['Sufficient', 'Limited', 'T1621', 'idp', '1 record from 1 source', '4 records from 2 sources', 'Survives losing any one or two sources', 'Only two together: a and b', 'not stronger support', '2 records (analyst notes, undated or rejected)', 'Appears: T7777', 'Each run removes one source.']) {
      assert.ok(html.includes(text), text);
    }
    assert.ok(!html.includes('<img'), 'names from evidence are escaped');
  });

  it('offers only the button before a run', () => {
    const html = renderToStaticMarkup(<StressTest caseId="c" />);
    assert.ok(html.includes('Run stress test') && !html.includes('<table'));
  });
});

describe('Case verdict at a glance', () => {
  const suff = (verdict: 'sufficient' | 'limited' | 'insufficient', codes: string[], meanings: string[]) => ({
    verdict, rule_version: 'suff-v5', reason_codes: codes, reasons: codes.map((code, i) => ({ code, meaning: meanings[i] })),
    assessment_sha256: 'a', abstain: false, counts: { events: 2, evidence_units: 2, relevant: 2, attested: 2, corroborating: 1 }, evidence_ids: [],
  });

  it('puts the verdict, its reasons, the rule findings and what would change it first', () => {
    const data = {
      incidents: [{ incident_id: 'i1', event_count: 5, hosts: ['ws-hr-02'], mitre: [{ technique_id: 'T1566.001' }],
        sufficiency: suff('limited', ['CONTRADICTORY_EVIDENCE:outcome'], ['Records disagree about the outcome.']) }],
      batch_sufficiency: null,
    } as never;
    const html = renderToStaticMarkup(<CaseVerdictSummary data={data} />);
    for (const text of ['Case verdict', 'Limited', 'Incident 1: 5 events on ws-hr-02', 'Records disagree about the outcome.', 'T1566.001', 'Rests on 2 independent evidence units from 2 events; 1 corroborating', 'No language model']) {
      assert.ok(html.includes(text), text);
    }
  });

  it('shows the batch verdict when no incident formed, and nothing when there is no result to summarise', () => {
    const batch = { incidents: [], batch_sufficiency: suff('insufficient', [], []) } as never;
    assert.ok(renderToStaticMarkup(<CaseVerdictSummary data={batch} />).includes('No incident could be formed'));
    assert.strictEqual(renderToStaticMarkup(<CaseVerdictSummary data={{ incidents: [], batch_sufficiency: null } as never} />), '');
  });
});

describe('Incident severity is labelled as source-reported, not as the conclusion', () => {
  it('shows the reported severity with the rule tactics and points to the verdict', () => {
    const src = readFileSync(new URL('../src/components/MultiSourcePanel.tsx', import.meta.url), 'utf8');
    assert.ok(src.includes('Severity reported by the sources:'));
    assert.ok(src.includes('Tactics matched by detection rules:'));
    assert.ok(src.includes('The evidence verdict below, not this label, is the conclusion.'));
  });
});

describe('Verdict history', () => {
  const digest = (verdict: 'sufficient' | 'limited', records: number, sources: Record<string, number>, reasons: string[] = []) =>
    ({ verdict, records, duplicates_collapsed: 0, contradictions: 0, sources, reasons, techniques: [], used_ai: false });
  const later = {
    investigation_id: 'r2', created_at: '2026-12-01T10:00:00Z', actor: 'viva_lead', verdict: 'limited' as const,
    digest: digest('limited', 2, { 'idp-a': 1, 'idp-b': 1 }, ['CONTRADICTORY_EVIDENCE:outcome']),
    change: { verdict: 'lower' as const, records_added: 1, records_removed: 0, sources_added: ['idp-b'], sources_removed: [],
      reasons_added: ['CONTRADICTORY_EVIDENCE:outcome'], reasons_resolved: [], techniques_added: [], techniques_removed: [] },
  };
  const first = { investigation_id: 'r1', created_at: '2026-12-01T09:00:00Z', actor: 'viva_analyst', verdict: 'sufficient' as const,
    digest: digest('sufficient', 1, { 'idp-a': 1 }), change: null };

  it('explains a change in plain words from the stored difference', () => {
    const text = explainChange(later, 'sufficient');
    for (const t of ['Verdict fell from Sufficient to Limited.', '1 record added.', 'New source: idp-b.', 'Newly noted: contradictory evidence (outcome).']) {
      assert.ok(text.includes(t), t);
    }
    assert.ok(explainChange(first, null).startsWith('First run: 1 record from 1 source.'));
  });

  it('lists runs newest first and stays hidden for a case investigated only once', () => {
    const html = renderToStaticMarkup(<VerdictHistory caseId="c" initialRuns={[later, first]} />);
    assert.ok(html.includes('How the verdict changed') && html.indexOf('viva_lead') < html.indexOf('viva_analyst'));
    assert.strictEqual(renderToStaticMarkup(<VerdictHistory caseId="c" initialRuns={[first]} />), '');
  });
});

describe('Detection rules tab', () => {
  const data = {
    investigation_id: 'i', evidence_fingerprint: 'f'.repeat(64), schema: 'detection-candidates-v1', generator: 'de-templates-v1', statement: 'Tested only against the examples shown.',
    candidates: [{
      incident: 1, technique_id: 'T1566.002', technique_name: 'Phishing: Spearphishing Link', rule_id: 'R', verdict: 'sufficient',
      behaviour: 'domain_indicator', indicator_rule: true, state: 'VALIDATED' as const,
      rule: { id: 'r1', title: 'DNS Lookup of <script>x</script>' }, sigma_yaml: 'title: x', rule_sha256: 'a',
      validation: { passed: true, errors: [], unsupported_fields: [] },
      tests: [{ name: 'Observed in this case', kind: 'positive' as const, from_evidence: true, matched: true, passed: true },
              { name: 'Unrelated popular domain', kind: 'negative' as const, from_evidence: false, matched: false, passed: true }],
      false_positive_assessment: { band: 'UNKNOWN', risks: ['Indicator rule.'], benign_examples_tried: 1, benign_examples_matched: 0, statement: 's' },
      evidence: [{ evidence_id: 'e', evidence_type: 'network.dns', source_system: 'resolver', raw_sha256: 'h' }], limitation: 'Shows a lookup.',
    }],
    abstentions: [{ incident: 1, technique_id: 'T1055', technique_name: 'Process Injection', rule_id: 'R2', verdict: 'sufficient',
      reason_code: 'TOOL_ASSERTED_ONLY', explanation: "The finding rests only on a forensic tool's interpretation." }],
  };

  it('shows each candidate with its tests, risk and limits, and each refusal with its reason, escaped', () => {
    const html = renderToStaticMarkup(<AuthProvider><DetectionRules caseId="c" initial={data} /></AuthProvider>);
    for (const t of ['Validated, not approved', 'Should match', 'Should not match', '(from the case records)', 'Indicator rule',
                     'No rule written', 'T1055', 'Tested only against the examples shown.']) {
      assert.ok(html.includes(t), t);
    }
    assert.ok(!html.includes('<script>'), 'evidence-derived text is escaped');
  });

  it('says when the same behaviour was found in another incident', () => {
    const merged = { ...data, candidates: [{ ...data.candidates[0], also_in_incidents: [3] }] };
    const html = renderToStaticMarkup(<AuthProvider><DetectionRules caseId="c" initial={merged} /></AuthProvider>);
    assert.ok(html.includes('The same behaviour was found in incident 3'));
    assert.ok(!renderToStaticMarkup(<AuthProvider><DetectionRules caseId="c" initial={data} /></AuthProvider>).includes('The same behaviour'));
  });

  it('offers only the button before a run', () => {
    const html = renderToStaticMarkup(<AuthProvider><DetectionRules caseId="c" /></AuthProvider>);
    assert.ok(html.includes('Generate candidate rules') && !html.includes('No rule written'));
  });
});

describe('Detection rule review', () => {
  const base = {
    incident: 1, technique_id: 'T1547.001', technique_name: 'Registry Run Keys', rule_id: 'R', verdict: 'sufficient', behaviour: 'registry_persistence',
    indicator_rule: false, state: 'VALIDATED' as const, rule: { id: 'r', title: 'Run key' }, sigma_yaml: 'title: x', rule_sha256: 'a'.repeat(64),
    validation: { passed: true, errors: [], unsupported_fields: [] }, tests: [],
    false_positive_assessment: { band: 'LOWER_RISK_UNMEASURED', risks: [], benign_examples_tried: 0, benign_examples_matched: 0, statement: '' },
    evidence: [], limitation: 'x',
  };

  it('offers approval only to a reviewer, and download only once approved', () => {
    const notReviewed = { ...base, review: { state: 'not_reviewed' as const, decision: null, reviewed_by: null, reviewed_at: null, note: null } };
    const run = { investigation_id: 'i', evidence_fingerprint: 'f'.repeat(64) };
    const lead = renderToStaticMarkup(<RuleReview caseId="c" c={notReviewed} canReview run={run} />);
    assert.ok(lead.includes('Approve this rule') && !lead.includes('Download approved rule'));
    const viewer = renderToStaticMarkup(<RuleReview caseId="c" c={notReviewed} canReview={false} run={run} />);
    assert.ok(!viewer.includes('Approve this rule') && viewer.includes('Only the case lead can approve'));
    const approved = { ...base, review: { state: 'approved' as const, decision: 'approved' as const, reviewed_by: 'viva_lead', reviewed_at: 't', note: '<b>ok</b>' } };
    const done = renderToStaticMarkup(<RuleReview caseId="c" c={approved} canReview run={run} />);
    assert.ok(done.includes('Download approved rule') && !done.includes('Approve this rule') && !done.includes('<b>ok</b>'));
  });

  it('says plainly when the evidence changed after the decision', () => {
    const stale = { ...base, review: { state: 'stale' as const, decision: 'approved' as const, reviewed_by: 'viva_lead', reviewed_at: 't', note: null } };
    const html = renderToStaticMarkup(<RuleReview caseId="c" c={stale} canReview run={{ investigation_id: 'i', evidence_fingerprint: 'f'.repeat(64) }} />);
    assert.ok(html.includes('no longer applies') && !html.includes('Download approved rule'));
  });
});

describe('Evidence integrity check', () => {
  const base = { schema: 'evidence-integrity-v2', checked_at: '2026-12-02T10:00:00Z', checked_by: 'viva_analyst', records: 3, truncated: false,
    limitation: 'Nothing here shows whether the source itself was truthful.',
    anchor: { status: 'matches' as const, investigation_id: 'i', investigated_at: '2026-12-02T09:00:00Z' } };

  it('reports all records unchanged, with the limitation and past checks', () => {
    const html = renderToStaticMarkup(<EvidenceIntegrity caseId="c" initialResult={{ ...base, unchanged: 3, changed: [], missing: [] }}
      initialHistory={[{ checked_at: '2026-12-02T10:00:00Z', checked_by: 'viva_analyst', records: 3, unchanged: 3, changed: 0, missing: 0 }]} />);
    for (const t of ['All records unchanged', '3 of 3 unchanged since ingestion', 'source itself was truthful', 'Previous checks (1)', 'Matches the evidence fingerprint']) {
      assert.ok(html.includes(t), t);
    }
  });

  it('names each changed or missing record by its exhibit reference', () => {
    const html = renderToStaticMarkup(<EvidenceIntegrity caseId="c" initialHistory={[]}
      initialResult={{ ...base, unchanged: 1, changed: ['9a1b2c3d-0000-0000-0000-000000000000'], missing: ['5e6f7a8b-0000-0000-0000-000000000000'] }} />);
    assert.ok(html.includes('2 records failed') && html.includes('9a1b2c3d') && html.includes('title="5e6f7a8b-0000-0000-0000-000000000000"'));
  });

  it('never says all unchanged when only part was checked, and flags a differing fingerprint', () => {
    const part = renderToStaticMarkup(<EvidenceIntegrity caseId="c" initialHistory={[]}
      initialResult={{ ...base, records: 5000, unchanged: 5000, changed: [], missing: [], truncated: true,
        anchor: { status: 'not_checked_truncated' as const, investigation_id: 'i', investigated_at: null } }} />);
    assert.ok(part.includes('First 5,000 unchanged, the rest not checked') && !part.includes('All records unchanged'));
    const differs = renderToStaticMarkup(<EvidenceIntegrity caseId="c" initialHistory={[]}
      initialResult={{ ...base, unchanged: 3, changed: [], missing: [], anchor: { status: 'differs' as const, investigation_id: 'i', investigated_at: null } }} />);
    assert.ok(differs.includes('fingerprint differs') && differs.includes('a record and its digest were rewritten'));
  });
});

describe('Privacy-safe report copy', () => {
  it('offers a privacy-safe copy next to the approved report', () => {
    const src = readFileSync(new URL('../src/components/MultiSourcePanel.tsx', import.meta.url), 'utf8');
    assert.ok(src.includes('Download privacy-safe copy') && src.includes('download(true)'));
  });
});

describe('Awaiting your decision', () => {
  it('lists each case that needs the lead, with why', () => {
    const html = renderToStaticMarkup(<AwaitingReview initialItems={[
      { case_id: 'a', case_number: 'CASE-7', title: 'Invoice phishing', severity: 'high', review_state: 'stale', verdict: 'sufficient', investigated_at: null },
    ]} />);
    assert.ok(html.includes('CASE-7 Invoice phishing') && html.includes('Decision out of date') && html.includes('evidence sufficient'));
  });

  it('shows the newest eight and counts the rest', () => {
    const many = Array.from({ length: 11 }, (_, n) => ({ case_id: `c${n}`, case_number: `CASE-${n}`, title: 't', severity: 'low', review_state: 'not_reviewed', verdict: null, investigated_at: null }));
    const html = renderToStaticMarkup(<AwaitingReview initialItems={many} />);
    assert.ok(html.includes('CASE-7') && !html.includes('CASE-8') && html.includes('and 3 more'));
  });

  it('says so when nothing waits', () => {
    assert.ok(renderToStaticMarkup(<AwaitingReview initialItems={[]} />).includes('Nothing waits for your decision'));
  });
});

describe('AISOP incident priority (ADR-022)', () => {
  const prio: IncidentPriority = {
    priority_version: 'prio-v1', score: 90, band: 'P1', ti_band_cap_applied: false, contradictions_disclosed: 0,
    not_used: ['analyst_statements', 'ai_output'],
    statement: 'Priority orders the triage queue. It is not a verdict and not proof of an attack.',
    factors: [
      { factor: 'upstream_severity', contribution: 40, source: 'upstream', detail: 'Highest severity reported by the sources: critical' },
      { factor: 'sufficiency_verdict', contribution: 20, source: 'sufficiency_gate', detail: 'Evidence sufficiency verdict: sufficient (read only, not changed)' },
      { factor: 'threat_intel', contribution: 0, source: 'threat_intel_context', detail: '<img src=x onerror=alert(1)>' },
    ],
  };

  it('shows band and score next to the upstream severity, with an expandable why list in the given order', () => {
    const d = data('sufficient');
    const html = render(<MultiSourceResultView data={{ ...d, incidents: [{ ...d.incidents[0], priority: prio }] }} />);
    assert.ok(html.includes('Severity reported by the sources') && html.includes('AISOP priority'));
    assert.ok(html.includes('>P1<') && html.includes('score 90 of 100'));
    assert.ok(html.includes('<details') && html.includes('Why this priority?'));
    const i = html.indexOf('Highest severity reported'), j = html.indexOf('Evidence sufficiency verdict: sufficient');
    assert.ok(i > 0 && j > i, 'factors keep the backend order');
    assert.ok(html.includes('It is not a verdict') && html.includes('Analyst statements and AI output are not used'));
    assert.ok(html.includes('Threat-intelligence context (not evidence)'));
    assert.ok(!html.includes('<img src=x') && html.includes('&lt;img'), 'factor text is escaped');
  });

  it('discloses the TI band cap and says plainly when a stored run has no priority', () => {
    assert.ok(renderToStaticMarkup(<PrioritySection p={{ ...prio, band: 'P2', ti_band_cap_applied: true }} />).includes('may not lift the band to P1'));
    const none = renderToStaticMarkup(<PrioritySection p={undefined} />);
    assert.ok(none.includes('not computed for this run') && !none.includes('score'));
  });

  it('uses no em dash and no emoji', () => {
    const html = renderToStaticMarkup(<PrioritySection p={prio} />) + renderToStaticMarkup(<PrioritySection p={null} />);
    assert.ok(!html.includes('—') &&!/\p{Extended_Pictographic}/u.test(html));
  });
});

describe('who sees the review buttons (matches the server rule)', () => {
  it('any current case lead, including a tier-1 analyst, may review; a non-lead may not', async () => {
    const { reviewAllowed } = await import('../src/components/MultiSourcePanel');
    assert.equal(reviewAllowed(true, false), true);   // tier-1 lead: button shown; the server refuses self-approval with 409
    assert.equal(reviewAllowed(true, true), true);
    assert.equal(reviewAllowed(false, true), false);  // tier-2 member who is not the lead
    assert.equal(reviewAllowed(undefined, true), true);
    assert.equal(reviewAllowed(undefined, false), false);
  });
});
