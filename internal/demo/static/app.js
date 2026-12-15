// Page code for the Driftwood demo. It runs under a strict Content-Security-Policy, so it lives in this file and
// writes text only (textContent), never markup.
(() => {
  'use strict';
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  // Keep each action's label, the name of its button, in step with what the form will send.
  const admin = $('#admin');
  if (admin) {
    const sync = () => {
      const email = $('[name=email]', admin).value.trim() || 'someone';
      const select = $('[name=project]', admin);
      const project = select.selectedOptions[0] ? select.selectedOptions[0].textContent : '';
      admin.setAttribute('label', project ? `Add ${email} as an admin of ${project}` : `Add ${email} as an admin`);
    };
    admin.addEventListener('input', sync);
    admin.addEventListener('change', sync);
    sync();
  }
  const transfer = $('#transfer');
  if (transfer) {
    const sync = () => {
      const select = $('[name=member]', transfer);
      const name = select.selectedOptions[0] ? select.selectedOptions[0].dataset.name : 'someone';
      transfer.setAttribute('label', `Transfer ownership of ${transfer.dataset.workspace} to ${name}`);
    };
    transfer.addEventListener('change', sync);
    sync();
  }

  const result = (el, text, kind) => {
    const out = $(`[data-result-for="${el.dataset.result || el.id}"]`);
    if (!out) return;
    out.textContent = text;
    out.dataset.kind = kind;
  };

  const refusalWords = {
    no_approver: 'this needs a security key, and no way to approve that is set up here is strong enough. Nothing was done.',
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
    const projects = $('#projects');
    if (projects && Array.isArray(state.projects)) {
      const left = new Set(state.projects.map((p) => p.id));
      for (const row of $$('[data-project]', projects)) {
        if (!left.has(row.dataset.project)) row.remove();
      }
      $('#projects-empty').hidden = left.size > 0;
      const select = $('#admin-project');
      if (select) {
        for (const o of Array.from(select.options)) {
          if (!left.has(o.value)) o.remove();
        }
        select.dispatchEvent(new Event('change', { bubbles: true }));
      }
    }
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
        ['Approved with', r.approver_words], ['How strong', r.tier_words], ['Binding', r.binding_words],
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
