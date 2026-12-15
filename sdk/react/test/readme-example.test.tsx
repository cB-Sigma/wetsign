// The copy-paste example from README.md, kept here so that it is type-checked and runs.
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ForeignError, deferred, json, type FetchArgs } from './helpers.js';

const wetsignFetch = vi.hoisted(() => vi.fn<(...a: FetchArgs) => Promise<Response>>());
vi.mock('@cb-sigma/wetsign', () => ({ wetsignFetch, prepareEvidence: async () => true }));

// ---- README example starts ----
import { useState } from 'react';
import { WetsignProvider, useWetsign } from '../src/index.js';

export function App() {
  return (
    <WetsignProvider enrollUrl="/settings/approvals">
      <FileReturn />
    </WetsignProvider>
  );
}

function FileReturn() {
  const { fetch, pending, waiting, error } = useWetsign();
  const [result, setResult] = useState('');

  async function submit() {
    setResult('');
    try {
      const res = await fetch('/api/filings', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ form: 'GSTR-3B', period: 'November 2026' }),
      });
      setResult(res.ok ? 'Submitted.' : `The server said no (${res.status}).`);
    } catch {
      // Not submitted: `error` says why.
    }
  }

  return (
    <div>
      <button onClick={submit} disabled={pending}>
        {waiting ? 'Waiting for your approval…' : pending ? 'Sending…' : 'Submit GSTR-3B for November 2026'}
      </button>
      {error?.code === 'cancelled' && <p>You cancelled. Nothing was submitted.</p>}
      {error && error.code !== 'cancelled' && <p role="alert">Not submitted: {error.detail}</p>}
      {result && <p>{result}</p>}
    </div>
  );
}
// ---- README example ends ----

afterEach(() => {
  cleanup();
  wetsignFetch.mockReset();
});

describe('the README example', () => {
  it('submits, showing the pending state', async () => {
    const d = deferred<Response>();
    wetsignFetch.mockReturnValue(d.promise);
    render(<App />);
    const b = screen.getByRole('button') as HTMLButtonElement;
    fireEvent.click(b);
    await waitFor(() => expect(b.disabled).toBe(true));
    expect(b.textContent).toBe('Sending…');
    await act(async () => d.resolve(json(200, {})));
    expect(screen.getByText('Submitted.')).toBeTruthy();
    expect(wetsignFetch.mock.calls[0][2]?.enrollUrl).toBe('/settings/approvals');
  });

  it('says so when the person cancels, and when the server refuses', async () => {
    render(<App />);
    wetsignFetch.mockRejectedValueOnce(new ForeignError('cancelled', 'Cancelled.'));
    fireEvent.click(screen.getByRole('button'));
    expect(await screen.findByText('You cancelled. Nothing was submitted.')).toBeTruthy();
    wetsignFetch.mockRejectedValueOnce(new ForeignError('action_changed', 'The action changed after it was approved.', 403));
    fireEvent.click(screen.getByRole('button'));
    expect((await screen.findByRole('alert')).textContent).toBe('Not submitted: The action changed after it was approved.');
  });
});
