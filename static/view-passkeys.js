'use strict';

// Classic-script view module; loaded before app.js, invoked after app initialization.
// ── Passkeys tab ────────────────────────────────────────────────────────────

let pkState = null;       // last passkeys response for the selected token
let pkLoadVersion = 0;
let pkFilter = '';        // search in the passkey list
const pkOpenDetails = new Set();   // credentials whose details are open
let pkConfirm = null;     // credential_id awaiting delete confirmation
let pkRename = null;      // credential_id being renamed

function credProtectLabel(level) {
  return level === 3 ? t('pk.protect3') : null;
}

function probeSummaryHtml(entry) {
  const p = entry?.probe;
  if (!p) return '';
  const c = p.counts || {};
  const parts = ['found', 'none', 'unsupported', 'uv_required', 'error'].filter(k => c[k])
    .map(k => `<li class="probe-${k}"><b>${c[k]}</b> ${escHtml(t(`probe.st.${k}`))}</li>`).join('');
  return `<div class="callout ${p.complete ? '' : 'warn'}">
    <div class="callout-title">${escHtml(t(p.complete ? 'probe.sum.complete' : 'probe.sum.partial', { asked: p.asked, when: relTime(p.at) }))}</div>
    <ul class="probe-counts">${parts}</ul>
    <div class="callout-text">${escHtml(t('probe.notLogin'))}</div></div>`;
}

function probedPasskeysHtml(token) {
  const entry = historyKeys.get(token.history_id);
  const sites = entry?.sites || [];
  const list = sites.length ? `<section class="card"><ul class="pk-list">${sites.map(s => `<li class="pk-item probe-item">
      ${serviceAvatar(s.rp_id, s.name)}
      <div class="pk-user"><div class="pk-user-name">${escHtml(s.rp_id)}</div>
        <div class="pk-user-sub">${escHtml(t('probe.accounts', { n: s.count }))}${s.partial ? ` · ${escHtml(t('probe.partialNames'))}` : ''}${s.source === 'probe' ? ` · ${escHtml(t('acc.src.probe'))}` : s.source === 'import' ? ` · ${escHtml(t('acc.src.import'))}` : ''}</div>
        ${(s.users || []).some(u => u.name || u.display) ? `<ul class="probe-users">${s.users.map(u => `<li>${escHtml(u.name || u.display || t('probe.unnamed'))}</li>`).join('')}</ul>` : ''}
      </div></li>`).join('')}</ul>
      <p class="field-hint">${escHtml(t('probe.checked', { n: entry.sites_probed || 0, when: relTime(entry.sites_updated) }))}</p></section>` : '';
  return `<div class="callout"><div class="callout-title">${escHtml(t('probe.title'))}</div>
      <div class="callout-text">${escHtml(t('probe.intro'))}</div>
      <div class="form-actions att-actions"><button type="button" class="btn btn-primary" data-act="probe">${escHtml(t(sites.length ? 'probe.again' : 'probe.start'))}</button></div></div>${probeSummaryHtml(entry)}${list}`;
}

function renderPasskeys() {
  const el = $('pk-content');
  const st = pkState;
  const token = tokens.get(selectedId);
  if (st && !st.supported && token && !token.offline) {
    el.innerHTML = probedPasskeysHtml(token);
    el.querySelector('[data-act=probe]').onclick = () => openProbe(token.id);
    return;
  }
  const gate = managementGateHtml(st, 'pk.unsupported');
  if (gate !== null) { el.innerHTML = gate; focusUnlockPin('passkeys'); return; }

  const total = st.rps.reduce((n, rp) => n + rp.credentials.length, 0);
  const summary = [t('pk.count', { n: total })];
  if (st.remaining != null) summary.push(t('tile.passkeys.free', { n: st.remaining }));
  let html = toolbarHtml(summary.join(' · '));

  if (!st.rps.length) {
    el.innerHTML = html + `<div class="callout"><div class="callout-title">${escHtml(t('pk.empty.title'))}</div>
      <div class="callout-text">${escHtml(t('pk.empty.text'))}</div></div>`;
    return;
  }

  // Search by website, service name or account
  const q = pkFilter.toLowerCase().trim();
  const hit = (rp, c) => !q || [rp.rp_id, rp.rp_name, c.user_name, c.display_name].some(v => String(v || '').toLowerCase().includes(q));
  const groups = st.rps.map(rp => ({ rp, creds: rp.credentials.filter(c => hit(rp, c)) })).filter(g => g.creds.length);
  html += `<div class="pk-search">${icon('search', 16)}
    <input type="search" id="pk-search" value="${escHtml(pkFilter)}" placeholder="${escHtml(t('pk.search'))}" aria-label="${escHtml(t('pk.search'))}" spellcheck="false">
    ${q ? `<span class="muted">${escHtml(t('pk.search.count', { n: groups.reduce((n, g) => n + g.creds.length, 0), total }))}</span>` : ''}</div>`;
  if (!groups.length) {
    el.innerHTML = html + `<p class="field-hint">${escHtml(t('pk.search.none'))}</p>`;
    return;
  }

  el.innerHTML = html;
  el.append(uiElement('section', {class: 'card pk-compact'}, groups.map(({rp, creds}) => passkeyGroupNode(rp, creds, st))));
  if (pkConfirm) el.append(uiElement('p', {class: 'field-hint'}, t('pk.delete.warning')));
}

function passkeyGroupNode(rp, creds, st) {
  const name = rp.rp_id || rp.rp_name || t('pk.unknownSite');
  const head = uiElement('div', {class: 'pk-group-head'}, serviceAvatarNode(rp.rp_id, rp.rp_name),
    uiElement('span', {class: 'pk-rp-name'}, name));
  if (rp.rp_name && rp.rp_name !== name) head.append(uiElement('span', {class: 'pk-rp-sub'}, rp.rp_name));
  if (creds.length > 1) head.append(uiElement('span', {class: 'pill'}, t('pk.accountsN', {n: creds.length})));
  return uiElement('div', {class: 'pk-group'}, head, uiElement('ul', {class: 'pk-list'}, creds.map(c => {
    const action = (act, content, cls = 'btn btn-secondary', attrs = {}) => uiElement('button',
      {type: 'button', class: cls, 'data-act': act, 'data-id': c.credential_id, ...attrs}, content);
    if (pkRename === c.credential_id) {
      return uiElement('li', {class: 'pk-item'}, uiElement('form', {class: 'pk-rename-form', 'data-id': c.credential_id},
        ...['display', 'name'].map(field => uiElement('input', {type: 'text', class: 'pk-rename-' + field,
          value: field === 'display' ? c.display_name : c.user_name, placeholder: t('pk.rename.' + field),
          'aria-label': t('pk.rename.' + field), maxlength: 64, spellcheck: 'false'})),
        uiElement('div', {class: 'pk-rename-actions'}, action('rename-cancel', t('pk.delete.cancel')),
          uiElement('button', {type: 'submit', class: 'btn btn-primary'}, t('fp.save')))));
    }
    const main = c.user_name || c.display_name || t('pk.noName');
    const sub = c.display_name && c.user_name && c.user_name !== c.display_name ? c.display_name : '';
    const userName = uiElement('div', {class: 'pk-user-name'}, main);
    if (sub) userName.append(' ', uiElement('span', {class: 'pk-user-sub'}, '· ' + sub));
    const values = uiElement('dl', {class: 'kv pk-kv'});
    if (Number.isSafeInteger(c.algorithm)) {
      values.append(uiElement('dt', {}, t('ft.algorithm')), uiElement('dd', {}, coseName(c.algorithm)));
    }
    const prot = credProtectLabel(c.cred_protect);
    if (prot) values.append(uiElement('dt', {}, t('pk.protection')), uiElement('dd', {}, prot));
    values.append(uiElement('dt', {}, t('pk.largeBlob')), uiElement('dd', {}, t(c.large_blob ? 'pk.yes' : 'pk.no')));
    for (const [label, value, act] of [['pk.credId', c.credential_id, 'copy-credential'], ['pk.userId', c.user_id, 'copy-user']]) {
      const cell = uiElement('dd', {class: 'pk-identifier'}, uiElement('code', {}, value || ''));
      cell.append(' ', value ? action(act, t('pk.copy'), 'btn-small', {'aria-label': t('pk.copy') + ': ' + t(label)}) : '—');
      values.append(uiElement('dt', {}, t(label)), cell);
    }
    const details = uiElement('details', {class: 'pk-details', 'data-cred': c.credential_id, open: pkOpenDetails.has(c.credential_id)},
      uiElement('summary', {}, t('pk.details')), values);
    const confirming = pkConfirm === c.credential_id;
    const row = uiElement('li', {class: 'pk-item' + (confirming ? ' confirming' : '')},
      uiElement('div', {class: 'pk-user'}, userName, details));
    if (confirming) row.append(uiElement('div', {class: 'pk-confirm', role: 'group', 'aria-label': t('pk.delete.confirm')},
      uiElement('span', {}, t('pk.delete.confirm')), action('cancel', t('pk.delete.cancel')), action('delete', t('pk.delete.do'), 'btn btn-danger')));
    else {
      const actions = uiElement('div', {class: 'pk-actions'});
      if (st.rename) actions.append(action('rename', [iconNode('pencil', 14), uiElement('span', {}, t('fp.rename'))], 'btn-small'));
      actions.append(action('ask-delete', [iconNode('trash', 14), uiElement('span', {}, t('pk.delete.do'))], 'btn-small danger'));
      row.append(actions);
    }
    return row;
  })));
}

// retried: the key rejected the unlock (expired) – reload once to get the
// locked state and show the unlock form with a hint instead of an error
async function loadPasskeys(token, retried = false) {
  const version = ++pkLoadVersion;
  pkState = null;
  if (!retried) unlockError = null;
  pkConfirm = null;
  renderPasskeys();
  try {
    const st = await call('passkeys', { token_id: token.id });
    if (selectedId !== token.id || version !== pkLoadVersion) return;
    pkState = st;
  } catch (e) {
    if (selectedId !== token.id || version !== pkLoadVersion) return;
    if (isLocked(e) && !retried) { unlockError = errorMessage(e); return loadPasskeys(token, true); }
    pkState = isBusy(e) ? { busy: true } : { error: errorMessage(e) };
  }
  renderPasskeys();
}

function findPasskey(credId) {
  for (const rp of pkState?.rps || []) {
    const c = rp.credentials.find(x => x.credential_id === credId);
    if (c) return { rp, c };
  }
  return null;
}

async function renamePasskey(credId, displayName, name) {
  const token = tokens.get(selectedId);
  const found = findPasskey(credId);
  if (!token || !found) return;
  try {
    pkState = await call('passkey_rename', {
      token_id: token.id, credential_id: credId, user_id: found.c.user_id,
      name, display_name: displayName, site: found.rp.rp_id || found.rp.rp_name,
    });
    pkRename = null;
    renderPasskeys();
    showToast(t('pk.rename.done'), 'success');
  } catch (e) {
    handleActionError(e, pkState);
  }
}

async function passkeyAction(action, credId) {
  const token = tokens.get(selectedId);
  if (!token) return;
  if (action === 'copy-credential' || action === 'copy-user') {
    const found = findPasskey(credId);
    const value = found?.c[action === 'copy-user' ? 'user_id' : 'credential_id'];
    if (value) return copyText(value, 'pk.copied');
    return;
  }
  if (action === 'reload') return loadPasskeys(token);
  if (action === 'ask-delete') { pkConfirm = credId; pkRename = null; return renderPasskeys(); }
  if (action === 'rename') { pkRename = credId; pkConfirm = null; return renderPasskeys(); }
  if (action === 'rename-cancel') { pkRename = null; return renderPasskeys(); }
  if (action === 'cancel') { pkConfirm = null; return renderPasskeys(); }
  if (action === 'delete') {
    pkConfirm = null;
    try {
      const found = (pkState?.rps || []).flatMap(rp => rp.credentials.map(c => ({ rp, c }))).find(x => x.c.credential_id === credId);
      pkState = await call('passkey_delete', {
        token_id: token.id,
        credential_id: credId,
        site: found ? (found.rp.rp_id || found.rp.rp_name) : '',
        user: found ? (found.c.user_name || found.c.display_name) : '',
      });
      renderPasskeys();
      showToast(t('pk.delete.done'), 'success');
    } catch (e) {
      handleActionError(e, pkState);
    }
  }
}
