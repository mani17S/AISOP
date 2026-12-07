/**
 * Security review 2026-12-07: display of hostile evidence values and evidence-file import errors.
 *
 * 1. A bidirectional override in a hostile value (file name `invoice\u202Efdp.exe` reads as "invoiceexe.pdf") must be shown
 *    as a visible marker wherever entity values are displayed, never passed through as an invisible control character.
 * 2. A malformed JSON Lines file must produce a fixed error message: the runtime's SyntaxError text quotes the untrusted file.
 *    The server's 500-record import limit is checked before upload.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { AuthProvider } from '../src/contexts/AuthContext';
import { GraphSection, parseEvidenceText } from '../src/components/DomainEvidencePanel';
import { revealInvisible } from '../src/utils/revealInvisible';
import type { GraphView } from '../src/types';

const SPOOF = 'file:invoice\u202Efdp.exe';

describe('revealInvisible', () => {
  it('replaces bidi overrides, isolates and zero-width characters with visible markers', () => {
    assert.strictEqual(revealInvisible(SPOOF), 'file:invoice[U+202E]fdp.exe');
    assert.strictEqual(revealInvisible('a\u2066b\u2069c\u200Bd\uFEFFe\u061Cf'), 'a[U+2066]b[U+2069]c[U+200B]d[U+FEFF]e[U+061C]f');
  });

  it('leaves ordinary text, including non-Latin scripts, unchanged', () => {
    for (const s of ['C:\\Users\\alice\\report.pdf', 'powershell -enc AAAA', 'مرحبا', '日本語', '']) assert.strictEqual(revealInvisible(s), s);
    assert.strictEqual(revealInvisible(null), null);
    assert.strictEqual(revealInvisible(undefined), undefined);
  });
});

describe('Entity graph shows spoofed values visibly', () => {
  const graph: GraphView = {
    observation_count: 2,
    nodes: [],
    edges: [{ subject: 'user:alice', predicate: 'EXECUTED', object: SPOOF, kind: 'stated', supporting_observations: ['e1'],
      independent_support: 1, sources: ['edr'], trust: ['raw_observed'], rationale: 'Stated directly' } as GraphView['edges'][number]],
    correlations: [{ observations: ['e1', 'e2'], strength: 'specific', shared_entities: [SPOOF], seconds_apart: 5, rationale: 'Same artefact',
      counts_as_corroboration: true } as GraphView['correlations'][number]],
    contradictions: [],
    uncertainties: [],
    truncated: false,
  };

  it('never emits the raw override character and shows the marker instead', () => {
    const html = renderToStaticMarkup(<AuthProvider><GraphSection graph={graph} /></AuthProvider>);
    assert.ok(!html.includes('\u202E'), 'raw U+202E must not reach the rendered output');
    assert.strictEqual(html.split('file:invoice[U+202E]fdp.exe').length - 1, 2, 'edge object and shared entity both show the marker');
  });
});

describe('parseEvidenceText', () => {
  it('parses a JSON array, an {evidence: [...]} object and JSON Lines', () => {
    assert.deepStrictEqual(parseEvidenceText('[{"a":1}]'), [{ a: 1 }]);
    assert.deepStrictEqual(parseEvidenceText('{"evidence":[{"a":1}]}'), [{ a: 1 }]);
    assert.deepStrictEqual(parseEvidenceText('{"a":1}\n\n{"a":2}\r\n'), [{ a: 1 }, { a: 2 }]);
  });

  it('reports a malformed line with fixed text that does not quote the file', () => {
    const secret = '<script>window.__xss=1</script> hostile-content-marker';
    assert.throws(
      () => parseEvidenceText(`{"a":1}\n${secret}\n`),
      (e: unknown) => e instanceof Error && /line 2 could not be read/.test(e.message) && !e.message.includes('hostile-content-marker') && !e.message.includes('<script'),
    );
  });

  it('refuses more records than the server accepts in one import', () => {
    const many = JSON.stringify(Array.from({ length: 501 }, (_, i) => ({ i })));
    assert.throws(() => parseEvidenceText(many), /501 records; at most 500/);
    assert.strictEqual(parseEvidenceText(JSON.stringify(Array.from({ length: 500 }, (_, i) => ({ i })))).length, 500);
  });
});
