// The phone approval page. The phone is its own WebAuthn client here: it fetches the stored action from the
// gate, shows it, and signs the gate's challenge with a credential that lives on the phone.
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);

  const fromB64 = (s) => {
    const pad = s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4);
    return Uint8Array.from(atob(pad), (c) => c.charCodeAt(0));
  };
  const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

  const post = async (path, body) => {
    const res = await fetch(path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body), credentials: 'same-origin', cache: 'no-store' });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || 'The request was refused.');
    return data;
  };

  const requestOptions = (o) => ({
    ...o,
    challenge: fromB64(o.challenge),
    allowCredentials: (o.allowCredentials || []).map((c) => ({ ...c, id: fromB64(c.id) })),
  });
  const creationOptions = (o) => ({
    ...o,
    challenge: fromB64(o.challenge),
    user: { ...o.user, id: fromB64(o.user.id) },
    excludeCredentials: (o.excludeCredentials || []).map((c) => ({ ...c, id: fromB64(c.id) })),
  });
  const assertionJSON = (c) => ({
    id: c.id, rawId: toB64(c.rawId), type: c.type,
    response: {
      clientDataJSON: toB64(c.response.clientDataJSON), authenticatorData: toB64(c.response.authenticatorData),
      signature: toB64(c.response.signature), userHandle: c.response.userHandle ? toB64(c.response.userHandle) : undefined,
    },
  });
  const attestationJSON = (c) => ({
    id: c.id, rawId: toB64(c.rawId), type: c.type, authenticatorAttachment: c.authenticatorAttachment || undefined,
    response: {
      clientDataJSON: toB64(c.response.clientDataJSON), attestationObject: toB64(c.response.attestationObject),
      transports: c.response.getTransports ? c.response.getTransports() : undefined,
    },
  });

  // A server's short reason as a sentence: capitalised, with a full stop.
  const sentence = (t) => {
    const s = String(t || '').trim();
    if (!s) return '';
    return s.charAt(0).toUpperCase() + s.slice(1) + (/[.!?…]$/.test(s) ? '' : '.');
  };

  const busy = (button, on) => {
    button.disabled = on;
    const sp = button.querySelector('.spinner');
    if (sp) sp.hidden = !on;
  };

  // An end state: one mark, a short title and one sentence. Everything else is hidden.
  const done = (kind, title, text) => {
    for (const id of ['loading', 'action', 'enrol']) $(id).hidden = true;
    for (const [id, k] of [['mark-ok', 'ok'], ['mark-no', 'no'], ['mark-warn', 'warn']]) $(id).toggleAttribute('hidden', k !== kind);
    const box = $('done');
    box.classList.remove('ok', 'no', 'warn');
    box.classList.add(kind);
    $('done-title').textContent = title;
    $('done-text').textContent = text;
    box.hidden = false;
    $('done-title').setAttribute('tabindex', '-1');
    $('done-title').focus();
  };

  const show = (id) => {
    $('loading').hidden = true;
    $(id).hidden = false;
  };

  const approve = async (approval, token) => {
    const view = await post('phone/view', { approval, token });
    const s = view.summary;
    $('site').textContent = s.site || location.host;
    $('message').textContent = s.message;
    document.title = 'Approve: ' + s.message;
    const dl = $('fields');
    for (const f of s.fields || []) {
      const dt = document.createElement('dt'); dt.textContent = f.label;
      const dd = document.createElement('dd'); dd.textContent = f.value;
      dl.append(dt, dd);
    }
    // The buttons say what they do, in the action's own words.
    $('approve').setAttribute('aria-label', 'Approve: ' + s.message);
    $('deny').setAttribute('aria-label', 'Refuse: ' + s.message);
    show('action');
    const error = (text) => { $('action-error').textContent = text; };
    $('approve').addEventListener('click', async () => {
      error('');
      busy($('approve'), true);
      $('deny').disabled = true;
      try {
        const cred = await navigator.credentials.get({ publicKey: requestOptions(view.options.publicKey) });
        await post('phone/complete', { approval, token, credential: assertionJSON(cred) });
        done('ok', 'Approved', 'Go back to your computer. It finishes there by itself.');
      } catch (e) {
        busy($('approve'), false);
        $('deny').disabled = false;
        error(e && e.name === 'NotAllowedError' ? 'Nothing was approved. Tap Approve to try again.' : (sentence(e && e.message) || 'That did not work. Nothing was approved.'));
      }
    });
    $('deny').addEventListener('click', async () => {
      $('approve').disabled = true;
      busy($('deny'), true);
      try { await post('phone/complete', { approval, token, deny: true }); } catch (e) { /* refused either way */ }
      done('no', 'Refused', 'Nothing was done. You can close this page.');
    });
  };

  const enrol = async (token) => {
    const begin = await post('phone/enrol/options', { token });
    const site = begin.site || location.host;
    $('enrol-site').textContent = site;
    $('enrol-site-inline').textContent = site;
    show('enrol');
    $('add').addEventListener('click', async () => {
      $('enrol-error').textContent = '';
      busy($('add'), true);
      try {
        const cred = await navigator.credentials.create({ publicKey: creationOptions(begin.options.publicKey) });
        await post('phone/enrol/finish', { token, credential: attestationJSON(cred) });
        done('ok', 'Phone added', 'This phone was added. It can approve once the waiting period is over.');
      } catch (e) {
        busy($('add'), false);
        $('enrol-error').textContent = e && e.name === 'NotAllowedError'
          ? 'Nothing was added. Tap “Add this phone” to try again.'
          : (sentence(e && e.message) || 'That did not work. Ask for a new code on your computer.');
      }
    });
  };

  const main = async () => {
    const frag = location.hash.slice(1).split('.');
    // Drop the token from the address bar and history as soon as it is read.
    history.replaceState(null, '', location.pathname);
    if (!window.PublicKeyCredential) {
      done('warn', 'This browser cannot approve', 'Open the code with your phone’s own camera or browser.');
      return;
    }
    try {
      if (frag[0] === 'a' && frag.length === 3) await approve(frag[1], frag[2]);
      else if (frag[0] === 'e' && frag.length === 2) await enrol(frag[1]);
      else done('warn', 'Nothing to approve', 'Scan the code shown on your computer to open this page.');
    } catch (e) {
      done('warn', 'This code cannot be used', (sentence(e && e.message) || 'This code has expired.') + ' Start again on your computer.');
    }
  };
  main();
})();
