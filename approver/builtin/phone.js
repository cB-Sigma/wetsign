// The phone approval page. The phone is its own WebAuthn client here: it fetches the stored action from the
// gate, shows it, and signs the gate's challenge with a credential that lives on the phone.
(() => {
  'use strict';
  const $ = (id) => document.getElementById(id);
  const status = (text) => { $('status').textContent = text; $('status').hidden = !text; };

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

  const approve = async (approval, token) => {
    const view = await post('phone/view', { approval, token });
    const s = view.summary;
    $('site').textContent = s.site || location.host;
    $('message').textContent = s.message;
    const dl = $('fields');
    for (const f of s.fields || []) {
      const dt = document.createElement('dt'); dt.textContent = f.label;
      const dd = document.createElement('dd'); dd.textContent = f.value;
      dl.append(dt, dd);
    }
    // The button says what it does, in the action's own words.
    $('approve').textContent = 'Approve: ' + s.message;
    $('action').hidden = false;
    status('');
    const done = (text) => { $('action').hidden = true; status(text); };
    $('approve').addEventListener('click', async () => {
      $('approve').disabled = true;
      try {
        const cred = await navigator.credentials.get({ publicKey: requestOptions(view.options.publicKey) });
        await post('phone/complete', { approval, token, credential: assertionJSON(cred) });
        done('Approved. Go back to your computer to finish.');
      } catch (e) {
        $('approve').disabled = false;
        status(e && e.name === 'NotAllowedError' ? 'Nothing was approved. Try again.' : (e.message || 'That did not work.'));
      }
    });
    $('deny').addEventListener('click', async () => {
      try { await post('phone/complete', { approval, token, deny: true }); } catch (e) { /* refused either way */ }
      done('Refused. Nothing was done.');
    });
  };

  const enrol = async (token) => {
    const begin = await post('phone/enrol/options', { token });
    $('enrol-site').textContent = begin.site || location.host;
    $('enrol').hidden = false;
    status('');
    $('add').addEventListener('click', async () => {
      $('add').disabled = true;
      try {
        const cred = await navigator.credentials.create({ publicKey: creationOptions(begin.options.publicKey) });
        await post('phone/enrol/finish', { token, credential: attestationJSON(cred) });
        $('enrol').hidden = true;
        status('This phone was added. It can approve once the waiting period is over.');
      } catch (e) {
        $('add').disabled = false;
        status(e.message || 'That did not work. Ask for a new code on your computer.');
      }
    });
  };

  const main = async () => {
    const frag = location.hash.slice(1).split('.');
    // Drop the token from the address bar and history as soon as it is read.
    history.replaceState(null, '', location.pathname);
    if (!window.PublicKeyCredential) { status('This browser cannot approve. Use your phone\'s own browser.'); return; }
    try {
      if (frag[0] === 'a' && frag.length === 3) await approve(frag[1], frag[2]);
      else if (frag[0] === 'e' && frag.length === 2) await enrol(frag[1]);
      else status('Scan the code shown on your computer to open this page.');
    } catch (e) {
      status(e.message || 'This code has expired. Start again on your computer.');
    }
  };
  main();
})();
