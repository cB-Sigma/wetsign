import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { StrictMode, createRef } from 'react';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { WetsignButton, WetsignEnroll, WetsignError, WetsignProvider } from '../src/index.js';
import { ForeignError, deferred, json, type FetchArgs } from './helpers.js';

const wetsignFetch = vi.hoisted(() => vi.fn<(...a: FetchArgs) => Promise<Response>>());
// The mocked browser package registers a stand-in <wetsign-enroll> as it loads, as the real one does.
vi.mock('@cb-sigma/wetsign', () => {
  if (!customElements.get('wetsign-enroll')) customElements.define('wetsign-enroll', class extends HTMLElement {});
  return { wetsignFetch, prepareEvidence: async () => true };
});

beforeAll(() => {
  vi.spyOn(console, 'warn').mockImplementation(() => undefined);
});

afterEach(() => {
  cleanup();
  wetsignFetch.mockReset();
  vi.mocked(console.warn).mockClear();
});

describe('WetsignButton', () => {
  it('is a real button named by its label, sending JSON with POST by default', async () => {
    wetsignFetch.mockResolvedValue(json(200, { ok: true }));
    const onSuccess = vi.fn();
    render(
      <WetsignButton action="/api/admins" json={{ email: 'sam@example.com', project: 'atlas' }} label="Add sam@example.com as an admin of Atlas" risk="change" onSuccess={onSuccess} className="primary" />,
    );
    const b = screen.getByRole('button', { name: 'Add sam@example.com as an admin of Atlas' });
    expect(b.getAttribute('type')).toBe('button');
    expect(b.textContent).toBe('Add sam@example.com as an admin of Atlas');
    expect(b.getAttribute('data-wetsign-risk')).toBe('change');
    expect(b.className).toBe('primary');
    fireEvent.click(b);
    await waitFor(() => expect(onSuccess).toHaveBeenCalledTimes(1));
    const [url, init] = wetsignFetch.mock.calls[0];
    expect(url).toBe('/api/admins');
    expect(init?.method).toBe('POST');
    expect(init?.body).toBe('{"email":"sam@example.com","project":"atlas"}');
    expect(new Headers(init?.headers).get('Content-Type')).toBe('application/json');
  });

  it('keeps the label as the accessible name when children are given', () => {
    render(
      <WetsignButton action="/api/account" method="DELETE" label="Delete account permanently">
        <span>Delete</span>
      </WetsignButton>,
    );
    const b = screen.getByRole('button', { name: 'Delete account permanently' });
    expect(b.textContent).toBe('Delete');
    expect(b.getAttribute('aria-label')).toBe('Delete account permanently');
  });

  it('shows the waiting state, busy and disabled, until the action settles', async () => {
    const d = deferred<Response>();
    wetsignFetch.mockReturnValue(d.promise);
    render(
      <StrictMode>
        <WetsignButton action="/api/account" method="delete" label="Delete account permanently" />
      </StrictMode>,
    );
    const b = screen.getByRole('button', { name: 'Delete account permanently' }) as HTMLButtonElement;
    fireEvent.click(b);
    await waitFor(() => expect(b.textContent).toBe('Waiting for your approval…'));
    expect(b.getAttribute('aria-busy')).toBe('true');
    expect(b.disabled).toBe(true);
    expect(b.getAttribute('aria-label')).toBe('Delete account permanently');
    expect(wetsignFetch.mock.calls[0][1]?.method).toBe('DELETE');
    await act(async () => d.resolve(json(204, null)));
    expect(b.textContent).toBe('Delete account permanently');
    expect(b.hasAttribute('aria-busy')).toBe(false);
    expect(b.disabled).toBe(false);
  });

  it('reports a cancelled approval, a refusal and an error response through onError', async () => {
    const onError = vi.fn();
    render(<WetsignButton action="/api/admins" label="Add sam@example.com as an admin of Atlas" onError={onError} />);
    const b = screen.getByRole('button');
    wetsignFetch.mockRejectedValueOnce(new ForeignError('cancelled', 'Cancelled.'));
    fireEvent.click(b);
    await waitFor(() => expect(onError).toHaveBeenCalledTimes(1));
    expect(onError.mock.calls[0][0].code).toBe('cancelled');
    wetsignFetch.mockRejectedValueOnce(new ForeignError('denied', 'Refused.', 403));
    fireEvent.click(b);
    await waitFor(() => expect(onError).toHaveBeenCalledTimes(2));
    expect(onError.mock.calls[1][0].code).toBe('denied');
    wetsignFetch.mockResolvedValueOnce(json(500, { detail: 'The member service is down.' }));
    fireEvent.click(b);
    await waitFor(() => expect(onError).toHaveBeenCalledTimes(3));
    const e = onError.mock.calls[2][0] as WetsignError;
    expect(e).toBeInstanceOf(WetsignError);
    expect(e.code).toBe('http_500');
    expect(e.detail).toBe('The member service is down.');
  });

  it('lets onClick stop the request', () => {
    render(<WetsignButton action="/x" label="Delete account permanently" onClick={(e) => e.preventDefault()} />);
    fireEvent.click(screen.getByRole('button'));
    expect(wetsignFetch).not.toHaveBeenCalled();
  });

  it.each(['Submit', 'ok', 'Continue', 'CONFIRM', 'send'])('warns once in development about the generic label %j', (label) => {
    render(
      <StrictMode>
        <WetsignButton action="/x" label={label} />
        <WetsignButton action="/y" label={label} />
      </StrictMode>,
    );
    expect(console.warn).toHaveBeenCalledTimes(1);
    expect(vi.mocked(console.warn).mock.calls[0][0]).toContain(`label "${label}" does not say what the button does`);
  });

  it('does not warn about a risk-worded label', () => {
    render(<WetsignButton action="/x" label="Add sam@example.com as an admin of Atlas" />);
    expect(console.warn).not.toHaveBeenCalled();
  });

  it('does not warn in production', () => {
    vi.stubEnv('NODE_ENV', 'production');
    try {
      render(<WetsignButton action="/x" label="Proceed" />);
      expect(console.warn).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllEnvs();
    }
  });
});

describe('WetsignEnroll', () => {
  it('renders the element with its attributes and registers the custom elements', async () => {
    const ref = createRef<HTMLElement>();
    const { container } = render(
      <StrictMode>
        <WetsignProvider endpoint="/approvals/">
          <WetsignEnroll ref={ref} signInUrl="/login" className="card" id="approvals" />
        </WetsignProvider>
      </StrictMode>,
    );
    const el = container.querySelector('wetsign-enroll')!;
    expect(el).not.toBeNull();
    expect(el.getAttribute('endpoint')).toBe('/approvals/');
    expect(el.getAttribute('sign-in-url')).toBe('/login');
    expect(el.getAttribute('class')).toBe('card');
    expect(el.id).toBe('approvals');
    expect(ref.current).toBe(el);
    await waitFor(() => expect(customElements.get('wetsign-enroll')).toBeDefined());
  });

  it('defaults the endpoint and prefers its own prop over the provider', () => {
    const { container, rerender } = render(<WetsignEnroll />);
    expect(container.querySelector('wetsign-enroll')!.getAttribute('endpoint')).toBe('/.wetsign/');
    rerender(
      <WetsignProvider endpoint="/approvals/">
        <WetsignEnroll endpoint="/other/" />
      </WetsignProvider>,
    );
    expect(container.querySelector('wetsign-enroll')!.getAttribute('endpoint')).toBe('/other/');
  });

  it('forwards the events the element sends, with their detail', () => {
    const onEnrolled = vi.fn();
    const onRemoved = vi.fn();
    const { container } = render(
      <StrictMode>
        <WetsignEnroll onEnrolled={onEnrolled} onRemoved={onRemoved} />
      </StrictMode>,
    );
    const el = container.querySelector('wetsign-enroll')!;
    el.dispatchEvent(new CustomEvent('wetsign-enrolled', { detail: { mode: 'key' }, bubbles: true }));
    el.dispatchEvent(new CustomEvent('wetsign-removed', { detail: { mode: 'phone' }, bubbles: true }));
    expect(onEnrolled).toHaveBeenCalledTimes(1);
    expect(onEnrolled).toHaveBeenCalledWith({ mode: 'key' });
    expect(onRemoved).toHaveBeenCalledWith({ mode: 'phone' });
  });

  it('uses the latest callbacks without re-attaching', () => {
    const first = vi.fn();
    const second = vi.fn();
    const { container, rerender } = render(<WetsignEnroll onEnrolled={first} />);
    rerender(<WetsignEnroll onEnrolled={second} />);
    container.querySelector('wetsign-enroll')!.dispatchEvent(new CustomEvent('wetsign-enrolled', { detail: { mode: 'passkey' } }));
    expect(first).not.toHaveBeenCalled();
    expect(second).toHaveBeenCalledWith({ mode: 'passkey' });
  });
});
