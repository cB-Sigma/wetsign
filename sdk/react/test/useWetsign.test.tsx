import { act, renderHook, waitFor } from '@testing-library/react';
import { StrictMode, type ReactNode } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { WetsignError, WetsignProvider, isWetsignError, useWetsign, useWetsignAction } from '../src/index.js';
import { ForeignError, challenge, deferred, json, refused, type FetchArgs } from './helpers.js';

const wetsignFetch = vi.hoisted(() => vi.fn<(...a: FetchArgs) => Promise<Response>>());
const prepareEvidence = vi.hoisted(() => vi.fn(async () => true));
vi.mock('@cb-sigma/wetsign', () => ({ wetsignFetch, prepareEvidence }));

afterEach(() => {
  wetsignFetch.mockReset();
  vi.restoreAllMocks();
});

const strict = ({ children }: { children: ReactNode }) => <StrictMode>{children}</StrictMode>;

/** Makes the mocked wetsignFetch behave like the real one: send, open the approval (onApprovalStart), then settle. */
function approvalThen(settle: Promise<Response>) {
  wetsignFetch.mockImplementation(async (input, init, options) => {
    await (options?.fetch ?? globalThis.fetch)(input, init);
    options!.onApprovalStart!({} as Parameters<NonNullable<NonNullable<typeof options>['onApprovalStart']>>[0]);
    return settle;
  });
}

describe('useWetsign', () => {
  it('resolves with the response and goes from pending to idle', async () => {
    const d = deferred<Response>();
    wetsignFetch.mockReturnValue(d.promise);
    const { result } = renderHook(() => useWetsign(), { wrapper: strict });
    expect(result.current.pending).toBe(false);
    let p!: Promise<Response>;
    act(() => {
      p = result.current.fetch('/api/admins', { method: 'POST', body: '{}' });
    });
    expect(result.current.pending).toBe(true);
    await act(async () => d.resolve(json(200, { ok: true })));
    const res = await p;
    expect(res.status).toBe(200);
    expect(result.current.pending).toBe(false);
    expect(result.current.error).toBeNull();
    expect(wetsignFetch).toHaveBeenCalledWith(
      '/api/admins',
      { method: 'POST', body: '{}' },
      expect.objectContaining({ signal: expect.any(AbortSignal), onApprovalStart: expect.any(Function), evidence: undefined }),
    );
  });

  it('says it is waiting for the person once the server asks for approval', async () => {
    const d = deferred<Response>();
    approvalThen(d.promise);
    const f = vi.fn(async () => challenge());
    const { result } = renderHook(() => useWetsign(), {
      wrapper: ({ children }) => <WetsignProvider fetch={f}>{children}</WetsignProvider>,
    });
    let p!: Promise<Response>;
    act(() => {
      p = result.current.fetch('/api/admins', { method: 'POST' });
    });
    await waitFor(() => expect(result.current.waiting).toBe(true));
    expect(result.current.pending).toBe(true);
    await act(async () => d.resolve(json(200, {})));
    await p;
    expect(result.current.waiting).toBe(false);
    expect(result.current.pending).toBe(false);
  });

  it('keeps the same fetch function across renders and under StrictMode', async () => {
    const { result, rerender } = renderHook(() => useWetsign(), { wrapper: strict });
    const first = result.current.fetch;
    rerender();
    expect(result.current.fetch).toBe(first);
    // StrictMode mounts, unmounts and mounts again: the hook must still update its state afterwards.
    wetsignFetch.mockResolvedValue(json(200, {}));
    await act(async () => {
      await result.current.fetch('/x');
    });
    expect(result.current.pending).toBe(false);
  });

  it.each([
    ['cancelled', new ForeignError('cancelled', 'The approval was cancelled. Nothing was done.')],
    ['denied', new ForeignError('denied', 'The approval was refused.', 403)],
    ['action_changed', new ForeignError('action_changed', 'The action changed after it was approved.', 403)],
  ])('sets error and rejects when the approval ends as %s', async (code, err) => {
    wetsignFetch.mockRejectedValue(err);
    const onRefused = vi.fn();
    const { result } = renderHook(() => useWetsign(), {
      wrapper: ({ children }) => (
        <StrictMode>
          <WetsignProvider onRefused={onRefused}>{children}</WetsignProvider>
        </StrictMode>
      ),
    });
    let caught: unknown;
    await act(async () => {
      await result.current.fetch('/api/admins', { method: 'POST' }).catch((e: unknown) => (caught = e));
    });
    expect(caught).toBe(err);
    expect(caught instanceof WetsignError).toBe(true);
    expect(isWetsignError(caught)).toBe(true);
    expect(result.current.error?.code).toBe(code);
    expect(result.current.pending).toBe(false);
    expect(onRefused).toHaveBeenCalledWith(err);
    if (code === 'cancelled') expect(result.current.error?.name).toBe('AbortError');
    act(() => result.current.reset());
    expect(result.current.error).toBeNull();
  });

  it('turns a refusal the server sent without asking for approval into an error', async () => {
    wetsignFetch.mockResolvedValue(refused(403, 'tier_unavailable', 'No security key is set up for this account.'));
    const { result } = renderHook(() => useWetsign());
    let caught: WetsignError | undefined;
    await act(async () => {
      await result.current.fetch('/api/account', { method: 'DELETE' }).catch((e: WetsignError) => (caught = e));
    });
    expect(caught?.code).toBe('tier_unavailable');
    expect(caught?.status).toBe(403);
    expect(result.current.error?.detail).toBe('No security key is set up for this account.');
  });

  it('passes other error responses through like fetch', async () => {
    wetsignFetch.mockResolvedValue(json(500, { error: 'boom' }));
    const { result } = renderHook(() => useWetsign());
    let res: Response | undefined;
    await act(async () => {
      res = await result.current.fetch('/x');
    });
    expect(res?.status).toBe(500);
    expect(result.current.error).toBeNull();
  });

  it('wraps a network failure as a WetsignError with code "network"', async () => {
    const cause = new TypeError('Failed to fetch');
    wetsignFetch.mockRejectedValue(cause);
    const { result } = renderHook(() => useWetsign());
    let caught: WetsignError | undefined;
    await act(async () => {
      await result.current.fetch('/x').catch((e: WetsignError) => (caught = e));
    });
    expect(caught).toBeInstanceOf(WetsignError);
    expect(caught?.code).toBe('network');
    expect(caught?.cause).toBe(cause);
    expect(result.current.error?.code).toBe('network');
  });

  it('rejects a second call at once while the first is waiting', async () => {
    const d = deferred<Response>();
    wetsignFetch.mockReturnValue(d.promise);
    const { result } = renderHook(() => useWetsign());
    let first!: Promise<Response>;
    act(() => {
      first = result.current.fetch('/a', { method: 'POST' });
    });
    let caught: WetsignError | undefined;
    await act(async () => {
      await result.current.fetch('/b', { method: 'POST' }).catch((e: WetsignError) => (caught = e));
    });
    expect(caught?.code).toBe('busy');
    expect(wetsignFetch).toHaveBeenCalledTimes(1);
    // The first one is not disturbed.
    expect(result.current.pending).toBe(true);
    expect(result.current.error).toBeNull();
    await act(async () => d.resolve(json(200, {})));
    expect((await first).status).toBe(200);
    // And a new call is accepted afterwards.
    wetsignFetch.mockResolvedValue(json(200, {}));
    await act(async () => {
      await result.current.fetch('/b');
    });
    expect(wetsignFetch).toHaveBeenCalledTimes(2);
  });

  it('does not update state after unmounting while waiting', async () => {
    const d = deferred<Response>();
    wetsignFetch.mockReturnValue(d.promise);
    const errors = vi.spyOn(console, 'error');
    const { result, unmount } = renderHook(() => useWetsign(), { wrapper: strict });
    let p!: Promise<Response>;
    act(() => {
      p = result.current.fetch('/x', { method: 'POST' });
    });
    unmount();
    d.resolve(json(200, {}));
    expect((await p).status).toBe(200);
    expect(errors).not.toHaveBeenCalled();
  });

  it('passes the provider settings to the browser package and reports an approved action', async () => {
    approvalThen(Promise.resolve(json(201, { id: 7 })));
    const onApproved = vi.fn();
    const f = vi.fn(async () => challenge());
    const { result } = renderHook(() => useWetsign(), {
      wrapper: ({ children }) => (
        <WetsignProvider endpoint="/approvals/" enrollUrl="/settings/approvals" onApproved={onApproved} fetch={f}>
          {children}
        </WetsignProvider>
      ),
    });
    await act(async () => {
      await result.current.fetch('/api/admins', { method: 'post' });
    });
    const options = wetsignFetch.mock.calls[0][2]!;
    expect(options.endpoint).toBe('/approvals/');
    expect(options.enrollUrl).toBe('/settings/approvals');
    expect(f).toHaveBeenCalledTimes(1);
    expect(onApproved).toHaveBeenCalledWith(expect.any(Response), { url: '/api/admins', method: 'POST' });
  });

  it('fetches a page token on mount, and sends evidence unless the provider switches it off', async () => {
    wetsignFetch.mockResolvedValue(json(200, {}));
    const on = renderHook(() => useWetsign());
    await waitFor(() => expect(prepareEvidence).toHaveBeenCalledTimes(1));
    await act(async () => {
      await on.result.current.fetch('/api/projects/delete', { method: 'POST' });
    });
    expect(wetsignFetch.mock.calls[0][2]!.evidence).toBeUndefined();
    prepareEvidence.mockClear();
    const off = renderHook(() => useWetsign(), { wrapper: ({ children }) => <WetsignProvider evidence={false}>{children}</WetsignProvider> });
    await act(async () => {
      await off.result.current.fetch('/api/projects/delete', { method: 'POST' });
    });
    expect(wetsignFetch.mock.calls[1][2]!.evidence).toBe(false);
    expect(prepareEvidence).not.toHaveBeenCalled();
  });

  it('cancels an open approval when the component unmounts', async () => {
    const d = deferred<Response>();
    let signal: AbortSignal | undefined;
    wetsignFetch.mockImplementation(async (_i, _n, options) => {
      signal = options!.signal;
      return d.promise;
    });
    const { result, unmount } = renderHook(() => useWetsign());
    act(() => {
      void result.current.fetch('/api/projects/delete', { method: 'POST' }).catch(() => undefined);
    });
    await waitFor(() => expect(signal).toBeDefined());
    expect(signal!.aborted).toBe(false);
    unmount();
    expect(signal!.aborted).toBe(true);
    d.resolve(json(200, {}));
  });

  it('uses the defaults without a provider', async () => {
    wetsignFetch.mockResolvedValue(json(200, {}));
    const { result } = renderHook(() => useWetsign());
    await act(async () => {
      await result.current.fetch('/x');
    });
    const options = wetsignFetch.mock.calls[0][2]!;
    expect(options.endpoint).toBeUndefined();
    expect(options.enrollUrl).toBeUndefined();
  });
});

describe('useWetsignAction', () => {
  it('runs the function with the protected fetch and keeps its result', async () => {
    wetsignFetch.mockResolvedValue(json(200, { member: 'sam@example.com' }));
    const { result } = renderHook(() =>
      useWetsignAction(async (fetch, email: string) => {
        const res = await fetch('/api/admins', { method: 'POST', body: JSON.stringify({ email }) });
        return (await res.json()) as { reference: string };
      }),
    );
    let out: unknown;
    await act(async () => {
      out = await result.current.run('sam@example.com');
    });
    expect(out).toEqual({ member: 'sam@example.com' });
    expect(result.current.data).toEqual({ member: 'sam@example.com' });
    expect(result.current.pending).toBe(false);
    expect(wetsignFetch.mock.calls[0][1]).toEqual({ method: 'POST', body: '{"email":"sam@example.com"}' });
  });

  it('never rejects: a cancelled approval resolves undefined and sets error', async () => {
    wetsignFetch.mockRejectedValue(new ForeignError('cancelled', 'Cancelled.'));
    const { result } = renderHook(() => useWetsignAction(async (fetch) => (await fetch('/x', { method: 'POST' })).status));
    let out: unknown = 'unset';
    await act(async () => {
      out = await result.current.run();
    });
    expect(out).toBeUndefined();
    expect(result.current.error).toBeInstanceOf(WetsignError);
    expect((result.current.error as WetsignError).code).toBe('cancelled');
    act(() => result.current.reset());
    expect(result.current.error).toBeNull();
  });

  it('keeps errors the function throws itself', async () => {
    wetsignFetch.mockResolvedValue(json(422, {}));
    const { result } = renderHook(() =>
      useWetsignAction(async (fetch) => {
        const res = await fetch('/x', { method: 'POST' });
        if (!res.ok) throw new Error('The new admin was not accepted.');
        return res;
      }),
    );
    await act(async () => {
      await result.current.run();
    });
    expect(result.current.error?.message).toBe('The new admin was not accepted.');
  });

  it('ignores run while running and keeps run stable', async () => {
    const d = deferred<Response>();
    wetsignFetch.mockReturnValue(d.promise);
    const { result, rerender } = renderHook(() => useWetsignAction(async (fetch) => (await fetch('/x', { method: 'POST' })).status), { wrapper: strict });
    const run = result.current.run;
    rerender();
    expect(result.current.run).toBe(run);
    let first!: Promise<number | undefined>;
    act(() => {
      first = result.current.run();
    });
    expect(result.current.pending).toBe(true);
    await act(async () => {
      expect(await result.current.run()).toBeUndefined();
    });
    await act(async () => d.resolve(json(200, {})));
    expect(await first).toBe(200);
    expect(wetsignFetch).toHaveBeenCalledTimes(1);
  });
});

describe('captcha', () => {
  const optionsOf = () => wetsignFetch.mock.calls.at(-1)![2]!;

  it('passes the provider-level captcha to the browser package', async () => {
    wetsignFetch.mockResolvedValue(json(200, { ok: true }));
    const get = () => 'provider-token';
    const { result } = renderHook(() => useWetsign(), {
      wrapper: ({ children }) => <WetsignProvider captcha={get}>{children}</WetsignProvider>,
    });
    await act(async () => void (await result.current.fetch('/api/members', { method: 'POST' })));
    expect(optionsOf().captcha).toBe(get);
  });

  it('lets useWetsign({ captcha }) override the provider, and keeps fetch stable', async () => {
    wetsignFetch.mockResolvedValue(json(200, { ok: true }));
    const { result, rerender } = renderHook(({ token }: { token: string }) => useWetsign({ captcha: token }), {
      initialProps: { token: 'hook-1' },
      wrapper: ({ children }) => <WetsignProvider captcha="provider-token">{children}</WetsignProvider>,
    });
    const first = result.current.fetch;
    await act(async () => void (await result.current.fetch('/api/members', { method: 'POST' })));
    expect(optionsOf().captcha).toBe('hook-1');
    rerender({ token: 'hook-2' });
    expect(result.current.fetch).toBe(first);
    await act(async () => void (await result.current.fetch('/api/members', { method: 'POST' })));
    expect(optionsOf().captcha).toBe('hook-2');
  });

  it('sends no captcha when none is set', async () => {
    wetsignFetch.mockResolvedValue(json(200, { ok: true }));
    const { result } = renderHook(() => useWetsign());
    await act(async () => void (await result.current.fetch('/api/members', { method: 'POST' })));
    expect(optionsOf().captcha).toBeUndefined();
  });
});
