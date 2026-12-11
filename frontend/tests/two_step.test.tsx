/**
 * Two-step verification (TOTP step-up, ADR-015 option 1) in the interface (jsdom, DOM-simulated).
 *
 * Verifies: the panel states and enrolment (setup key in groups of 4 and the otpauth URI as text, a 6-digit confirm, the key gone
 * after confirmation), disable with a code, the code prompt (numeric one-time-code field, focus, announced errors, cancel), the
 * withStepUp flow (asks first when the status says so, asks after MFA_CODE_REQUIRED, re-asks after MFA_CODE_INVALID, passes other
 * errors through), the header is set per request only, and the error text for step-up codes does not talk about the API key.
 */
import { dom } from './dom_setup';
import React, { act } from 'react';
import { createRoot, Root } from 'react-dom/client';
import { describe, it, beforeEach, afterEach, after } from 'node:test';
import assert from 'node:assert';
import { TwoStepPanel, groupKey } from '../src/components/TwoStepPanel';
import { StepUpCancelled, StepUpCodeDialog, StepUpHost, normaliseCode, promptForCode, withStepUp } from '../src/components/StepUp';
import { api, stepUpHeaders, STEP_UP_HEADER } from '../src/services/api';
import { ApiError, apiErrorFromResponse } from '../src/services/errors';
import { MfaStatus } from '../src/types';

after(() => {
  dom.window.close();
});

const realStart = api.startMfaEnrolment;
const realConfirm = api.confirmMfaEnrolment;
const realDisable = api.disableMfa;
const realStatus = api.getMfaStatus;

let container: HTMLElement;
let root: Root;

beforeEach(() => {
  container = document.createElement('div');
  document.body.appendChild(container);
  root = createRoot(container);
});

afterEach(() => {
  act(() => root.unmount());
  container.remove();
  api.startMfaEnrolment = realStart;
  api.confirmMfaEnrolment = realConfirm;
  api.disableMfa = realDisable;
  api.getMfaStatus = realStatus;
});

const OFF: MfaStatus = { enrolled: false, enabled: false, enforcement: 'enrolled', required_for: [], server_configured: true };
const ON: MfaStatus = { ...OFF, enrolled: true, enabled: true,
  required_for: ['multisource_review', 'multisource_export', 'detection_review', 'detection_export', 'lead_transfer'] };
const SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const URI = `otpauth://totp/AISOP:jdoe?secret=${SECRET}&issuer=AISOP&digits=6&period=30&algorithm=SHA1`;

const flush = () => act(async () => { await new Promise((r) => setTimeout(r, 0)); });
const text = () => container.textContent ?? '';
const q = <T extends Element>(sel: string) => container.querySelector(sel) as T | null;
const buttonByText = (label: string) =>
  Array.from(container.querySelectorAll('button')).find((b) => b.textContent === label) as HTMLButtonElement | undefined;
const setInput = (el: HTMLInputElement, value: string) => {
  Object.getOwnPropertyDescriptor(dom.window.HTMLInputElement.prototype, 'value')!.set!.call(el, value);
  el.dispatchEvent(new dom.window.Event('input', { bubbles: true }));
};
const submit = (form: HTMLFormElement) => form.dispatchEvent(new dom.window.Event('submit', { bubbles: true, cancelable: true }));
const err = (status: number, code: string, retryAfter?: string) =>
  apiErrorFromResponse(status, { detail: 'x', error: { code, message: 'server text' } }, null, retryAfter ?? null);

describe('helpers', () => {
  it('groups the setup key in fours and keeps only digits in a code', () => {
    assert.strictEqual(groupKey('ABCDEFGHIJ'), 'ABCD EFGH IJ');
    assert.strictEqual(normaliseCode(' 12 34-567a8 '), '123456');
  });

  it('sends the header only when there is a code', () => {
    assert.deepStrictEqual(stepUpHeaders(undefined), {});
    assert.deepStrictEqual(stepUpHeaders('123456'), { [STEP_UP_HEADER]: '123456' });
    assert.strictEqual(STEP_UP_HEADER, 'X-AISOP-TOTP');
  });

  it('explains step-up refusals without the API-key advice', () => {
    for (const code of ['MFA_CODE_REQUIRED', 'MFA_CODE_INVALID', 'MFA_ENROLMENT_REQUIRED']) {
      const e = err(code === 'MFA_ENROLMENT_REQUIRED' ? 403 : 401, code);
      assert.strictEqual(e.code, code);
      assert.ok(!/api key|authenticat|credential/i.test(e.message), e.message);
    }
    const limited = err(429, 'MFA_TOO_MANY_ATTEMPTS', '120');
    assert.ok(limited.message.includes('120 seconds') && limited.code === 'MFA_TOO_MANY_ATTEMPTS');
    assert.ok(err(401, 'AUTHENTICATION_REQUIRED').message.includes('API key'), 'other 401s unchanged');
  });
});

describe('withStepUp', () => {
  const deps = (status: MfaStatus | null, codes: (string | null)[]) => {
    const prompts: (string | null)[] = [];
    return {
      prompts,
      deps: {
        status: async () => status,
        prompt: async (_a: unknown, error: string | null) => { prompts.push(error); return codes.shift() ?? null; },
      },
    };
  };

  it('does not ask when the account needs no code', async () => {
    const d = deps(OFF, []);
    const seen: (string | undefined)[] = [];
    assert.strictEqual(await withStepUp('lead_transfer', async (c) => { seen.push(c); return 'ok'; }, d.deps), 'ok');
    assert.deepStrictEqual(seen, [undefined]);
    assert.strictEqual(d.prompts.length, 0);
  });

  it('asks first when the status says a code is needed', async () => {
    const d = deps(ON, ['123456']);
    const seen: (string | undefined)[] = [];
    await withStepUp('multisource_review', async (c) => { seen.push(c); return 1; }, d.deps);
    assert.deepStrictEqual(seen, ['123456']);
  });

  it('asks after MFA_CODE_REQUIRED and again after MFA_CODE_INVALID, showing why', async () => {
    const d = deps(null, ['111111', '222222']);
    const seen: (string | undefined)[] = [];
    const out = await withStepUp('multisource_export', async (c) => {
      seen.push(c);
      if (c === undefined) throw err(401, 'MFA_CODE_REQUIRED');
      if (c === '111111') throw err(401, 'MFA_CODE_INVALID');
      return 'released';
    }, d.deps);
    assert.strictEqual(out, 'released');
    assert.deepStrictEqual(seen, [undefined, '111111', '222222']);
    assert.strictEqual(d.prompts[0], null);
    assert.ok(d.prompts[1]?.includes('not accepted'));
  });

  it('stops with a polite message when cancelled, and passes other errors through', async () => {
    await assert.rejects(withStepUp('detection_review', async () => 1, deps(ON, [null]).deps),
      (e: unknown) => e instanceof StepUpCancelled && /Nothing was changed/.test((e as Error).message));
    const conflict = err(409, 'SELF_APPROVAL_REFUSED');
    await assert.rejects(withStepUp('multisource_review', async () => { throw conflict; }, deps(ON, ['123456']).deps),
      (e: unknown) => e === conflict);
  });
});

describe('code prompt', () => {
  it('is a labelled one-time-code field that gets focus, validates length and announces errors', async () => {
    let got: string | null = null;
    let cancelled = false;
    await act(() => root.render(<StepUpCodeDialog action="lead_transfer" error="That code was not accepted." onSubmit={(c) => { got = c; }}
                                                  onCancel={() => { cancelled = true; }} />));
    const dialog = q<HTMLElement>('[role="dialog"]')!;
    assert.ok(dialog && dialog.getAttribute('aria-modal') === 'true');
    const input = q<HTMLInputElement>('input')!;
    assert.strictEqual(input.getAttribute('inputmode'), 'numeric');
    assert.strictEqual(input.getAttribute('autocomplete'), 'one-time-code');
    assert.strictEqual(input.getAttribute('maxlength'), '6');
    assert.strictEqual(document.activeElement, input, 'focus moves into the field');
    assert.strictEqual(q('label')!.getAttribute('for'), input.id);
    assert.ok(q('[role="alert"]')!.textContent!.includes('not accepted'));
    assert.ok(text().includes('Hand this case to another lead'));
    await act(async () => { setInput(input, '12a3'); });
    await act(async () => { submit(q<HTMLFormElement>('form')!); });
    assert.strictEqual(got, null);
    assert.ok(q('[role="alert"]')!.textContent!.includes('all 6 digits'));
    await act(async () => { setInput(input, '123456'); });
    await act(async () => { submit(q<HTMLFormElement>('form')!); });
    assert.strictEqual(got, '123456');
    await act(async () => { buttonByText('Cancel')!.click(); });
    assert.ok(cancelled);
  });

  it('the host shows the prompt on request and resolves with the code or null', async () => {
    await act(() => root.render(<StepUpHost />));
    assert.strictEqual(q('[role="dialog"]'), null);
    let pending!: Promise<string | null>;
    await act(async () => { pending = promptForCode('detection_export', null); });
    assert.ok(q('[role="dialog"]'));
    await act(async () => { setInput(q<HTMLInputElement>('input')!, '654321'); });
    await act(async () => { submit(q<HTMLFormElement>('form')!); });
    assert.strictEqual(await pending, '654321');
    assert.strictEqual(q('[role="dialog"]'), null);
    await act(async () => { pending = promptForCode('detection_export', null); });
    await act(async () => { buttonByText('Cancel')!.click(); });
    assert.strictEqual(await pending, null);
  });
});

describe('Two-step verification panel', () => {
  it('starts enrolment, shows the key and URI as text, confirms with a code and hides the key afterwards', async () => {
    let confirmed = '';
    api.startMfaEnrolment = async () => ({ secret: SECRET, otpauth_uri: URI, digits: 6, period: 30, algorithm: 'SHA1' });
    api.confirmMfaEnrolment = async (code: string) => { confirmed = code; return ON; };
    await act(() => root.render(<TwoStepPanel initialStatus={OFF} />));
    assert.ok(text().includes('Two-step verification: Off'));
    await act(async () => { buttonByText('Set up')!.click(); });
    await flush();
    assert.ok(text().includes('JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP'));
    assert.ok(text().includes(URI) && text().includes('Enter a setup key'));
    assert.ok(buttonByText('Copy setup key') && buttonByText('Copy setup link'));
    assert.strictEqual(container.querySelectorAll('img, canvas, svg').length, 0, 'no QR image');
    const input = q<HTMLInputElement>('input.two-step-code')!;
    assert.strictEqual(input.getAttribute('autocomplete'), 'one-time-code');
    await act(async () => { setInput(input, '12'); });
    await act(async () => { submit(q<HTMLFormElement>('form')!); });
    assert.ok(q('[role="alert"]')!.textContent!.includes('6 digits') && confirmed === '');
    await act(async () => { setInput(input, '123456'); });
    await act(async () => { submit(q<HTMLFormElement>('form')!); });
    await flush();
    assert.strictEqual(confirmed, '123456');
    assert.ok(text().includes('Two-step verification: On') && text().includes('is on'));
    assert.ok(!text().includes('JBSW') && !text().includes(URI), 'the setup key is not shown again');
  });

  it('shows a refused code politely and turns off with a valid code', async () => {
    let calls = 0;
    api.disableMfa = async () => {
      calls += 1;
      if (calls === 1) throw err(401, 'MFA_CODE_INVALID');
      return { ...OFF };
    };
    await act(() => root.render(<TwoStepPanel initialStatus={ON} />));
    const input = q<HTMLInputElement>('input.two-step-code')!;
    await act(async () => { setInput(input, '000000'); });
    await act(async () => { submit(q<HTMLFormElement>('form')!); });
    await flush();
    const alert = q('[role="alert"]')!;
    assert.ok(alert.textContent!.includes('not accepted') && !/api key/i.test(alert.textContent!));
    assert.strictEqual(input.getAttribute('aria-invalid'), 'true');
    await act(async () => { setInput(q<HTMLInputElement>('input.two-step-code')!, '123456'); });
    await act(async () => { submit(q<HTMLFormElement>('form')!); });
    await flush();
    assert.ok(text().includes('Two-step verification: Off') && text().includes('is off'));
  });

  it('says when the server cannot offer set-up', async () => {
    await act(() => root.render(<TwoStepPanel initialStatus={{ ...OFF, server_configured: false }} />));
    assert.ok(text().includes('not available on this server'));
    assert.strictEqual(buttonByText('Set up'), undefined);
  });

  it('never renders server text as HTML', async () => {
    api.startMfaEnrolment = async () => ({ secret: '<img src=x onerror=alert(1)>', otpauth_uri: '<b>x</b>', digits: 6, period: 30, algorithm: 'SHA1' });
    await act(() => root.render(<TwoStepPanel initialStatus={OFF} />));
    await act(async () => { buttonByText('Set up')!.click(); });
    await flush();
    assert.strictEqual(container.querySelectorAll('img, b').length, 0);
  });
});

// keep ApiError referenced for type-only imports under esbuild
void ApiError;
