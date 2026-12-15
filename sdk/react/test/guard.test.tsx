// No mock here: the real @cb-sigma/wetsign upgrades <wetsign-guard> in the DOM emulator.
import { cleanup, render, waitFor } from '@testing-library/react';
import { createRef } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { WetsignGuard } from '../src/index.js';

beforeEach(() => {
  // The DOM emulator reports navigator.webdriver as true; a person's browser does not.
  Object.defineProperty(navigator, 'webdriver', { value: false, configurable: true });
});

afterEach(() => {
  cleanup();
  document.body.replaceChildren();
});

async function upgraded(el: Element | null): Promise<HTMLElement & { getSignals(): { signals: Record<string, true> } }> {
  await waitFor(() => expect(el?.querySelector('[data-wetsign-own]')).not.toBeNull());
  return el as never;
}

describe('WetsignGuard', () => {
  it('renders <wetsign-guard> around its children with its options as attributes', async () => {
    const ref = createRef<HTMLElement>();
    render(
      <WetsignGuard ref={ref} hold={2000} decoy={false} ask debug className="danger-zone" trapPrompt="Play one round first." trapHref="/play">
        <button>Delete project permanently</button>
      </WetsignGuard>,
    );
    const g = await upgraded(ref.current);
    expect(g.tagName).toBe('WETSIGN-GUARD');
    expect(g.getAttribute('hold')).toBe('2000');
    expect(g.getAttribute('decoy')).toBe('off');
    expect(g.getAttribute('class')).toBe('danger-zone');
    expect(g.hasAttribute('ask')).toBe(true);
    expect(g.hasAttribute('notice')).toBe(false);
    expect(g.querySelector('[data-wetsign-decoy]')).toBeNull();
    const a = g.querySelector('[data-wetsign-trap] a')!;
    expect(a.textContent).toBe('Play one round first.');
    expect(a.getAttribute('href')).toBe('/play');
    expect(g.querySelector('[data-wetsign-trap]')!.getAttribute('aria-hidden')).toBe('true');
  });

  it('calls onTrap and onSignal when a trap goes off', async () => {
    const onTrap = vi.fn();
    const onSignal = vi.fn();
    const ref = createRef<HTMLElement>();
    render(
      <WetsignGuard ref={ref} onTrap={onTrap} onSignal={onSignal} trapPrompt="Play one round first." trapHref="https://games.example/">
        <button>Delete project permanently</button>
      </WetsignGuard>,
    );
    const g = await upgraded(ref.current);
    (g.querySelector('[data-wetsign-decoy]') as HTMLButtonElement).click();
    const a = g.querySelector('[data-wetsign-trap] a') as HTMLAnchorElement;
    a.addEventListener('click', (e) => e.preventDefault());
    a.click();
    expect(onTrap.mock.calls.map((c) => c[0])).toEqual(['decoy', 'instruction']);
    expect(onSignal.mock.calls.map((c) => c[0])).toEqual(['decoy_pressed', 'trap_instruction']);
    expect(Object.keys(g.getSignals().signals).sort()).toEqual(['decoy_pressed', 'trap_instruction']);
  });

  it('ignores a trap link that is not http(s) or relative', async () => {
    const ref = createRef<HTMLElement>();
    render(
      <WetsignGuard ref={ref} trapPrompt="Play one round first." trapHref="javascript:alert(1)">
        <button>Delete project permanently</button>
      </WetsignGuard>,
    );
    const g = await upgraded(ref.current);
    expect(g.querySelector('[data-wetsign-trap] a')).toBeNull();
    expect(g.querySelector('[data-wetsign-trap]')!.textContent).toContain('Play one round first.');
  });
});
