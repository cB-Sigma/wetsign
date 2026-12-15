// Page code for the Seva demo portal. It runs under a strict Content-Security-Policy, so it lives in this file
// and writes text only (textContent), never markup.
(() => {
  'use strict';
  const $ = (sel, root = document) => root.querySelector(sel);
  const inr = new Intl.NumberFormat('en-IN', { maximumFractionDigits: 0 });

  // Keep each action's label, the name of its button, in step with what the form will send.
  const pay = $('#pay');
  if (pay) {
    const sync = () => {
      const payee = $('[name=payee]', pay).value.trim() || 'the payee';
      const amount = Number($('[name=amount]', pay).value);
      pay.setAttribute('label', `Pay ₹${Number.isFinite(amount) && amount > 0 ? inr.format(amount) : '?'} to ${payee}`);
    };
    pay.addEventListener('input', sync);
    sync();
  }
  const filing = $('#filing');
  if (filing) {
    const sync = () => {
      const form = $('[name=form]', filing).value;
      const period = $('[name=period]', filing).value || 'the period';
      filing.setAttribute('label', `Submit ${form} for ${period}`);
    };
    filing.addEventListener('input', sync);
    filing.addEventListener('change', sync);
    sync();
  }

  const result = (el, text, kind) => {
    const out = $(`[data-result-for="${el.id}"]`);
    if (!out) return;
    out.textContent = text;
    out.dataset.kind = kind;
  };

  const refusalWords = {
    no_approver: 'no configured way of approving can meet what this action requires (a registered, attested security key). Nothing was done.',
    action_changed: 'the request changed after it was approved. Nothing was done.',
    invalid_approval: 'the approval was not valid for this request. Nothing was done.',
    denied: 'the approval was refused. Nothing was done.',
    expired: 'the approval expired. Nothing was done.',
    rate_limited: 'too many approval requests; wait a minute. Nothing was done.',
    no_identity: 'you are not signed in. Nothing was done.',
  };

  document.addEventListener('wetsign-success', async (ev) => {
    let text = 'Done.';
    try {
      const body = await ev.detail.response.json();
      if (body && typeof body.message === 'string') text = body.message;
    } catch { /* keep the plain text */ }
    result(ev.target, text, 'success');
    refresh();
  });
  document.addEventListener('wetsign-refused', (ev) => {
    const { code, detail } = ev.detail || {};
    result(ev.target, `Refused (${code}): ${refusalWords[code] || detail || 'nothing was done.'}`, 'refused');
    refresh();
  });
  document.addEventListener('wetsign-cancelled', (ev) => {
    result(ev.target, 'Cancelled. Nothing was done.', 'cancelled');
  });

  const fmtTime = (iso) => {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? '' : d.toLocaleTimeString();
  };

  const render = (state) => {
    const log = $('#log');
    if (log) {
      log.replaceChildren(...state.log.map((e) => {
        const li = document.createElement('li');
        const t = document.createElement('time');
        t.textContent = fmtTime(e.time);
        li.append(t, ' ', e.text);
        return li;
      }));
      $('#log-empty').hidden = state.log.length > 0;
    }
    const box = $('#receipt');
    const r = state.receipt;
    if (box && r) {
      const message = document.createElement('p');
      message.className = 'message';
      message.textContent = r.message;
      const dl = document.createElement('dl');
      dl.className = 'facts';
      const rows = [
        ['Approved with', r.approver_words], ['Tier', r.tier_words], ['Binding', r.binding_words],
        ['Separation', r.separation_words], ['Display', r.display_words], ['Receipt', r.id],
      ];
      for (const [k, v] of rows) {
        const dt = document.createElement('dt');
        dt.textContent = k;
        const dd = document.createElement('dd');
        dd.textContent = v;
        dl.append(dt, dd);
      }
      box.replaceChildren(message, dl);
    }
  };

  async function refresh() {
    if (!$('#log')) return;
    try {
      const res = await fetch('/api/state', { credentials: 'same-origin', cache: 'no-store' });
      if (res.ok) render(await res.json());
    } catch { /* the page keeps what it shows */ }
  }
})();
