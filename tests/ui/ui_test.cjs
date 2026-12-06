// UI tests on the demo page (the real app page with the demo bridge – no
// Python backend, no real keys) in headless Chrome, driven through the
// DevTools protocol with real keyboard and mouse input.
//
//   node tests/ui/ui_test.cjs            (CHROME=/path/to/chrome to choose a browser)
//
// Fails (exit 1) on any failed check, uncaught page error, console error or
// timeout; then writes a screenshot and the browser log to
// build/ui-test-artifacts/ (UI_ARTIFACTS to change).

const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { launch, sleep, killAll, callPage } = require('./cdp.cjs');

const ROOT = path.resolve(__dirname, '..', '..');
const ARTIFACTS = process.env.UI_ARTIFACTS || path.join(ROOT, 'build', 'ui-test-artifacts');
const TIMEOUT_MS = Number(process.env.UI_TIMEOUT_MS || 180000);
const PYTHON = process.env.PYTHON || (process.platform === 'win32' ? 'python' : 'python3');

const KEYS = {
  Enter: { code: 'Enter', keyCode: 13, text: '\r' },
  ' ': { code: 'Space', keyCode: 32, text: ' ' },
  Tab: { code: 'Tab', keyCode: 9 },
  Escape: { code: 'Escape', keyCode: 27 },
  ArrowDown: { code: 'ArrowDown', keyCode: 40 },
  ArrowUp: { code: 'ArrowUp', keyCode: 38 },
  Home: { code: 'Home', keyCode: 36 },
  End: { code: 'End', keyCode: 35 },
  Backspace: { code: 'Backspace', keyCode: 8 },
};

async function main() {
  const page = execFileSync(PYTHON, [path.join(ROOT, 'tools', 'demo_page.py')], { encoding: 'utf8' }).trim();
  const browser = await launch({ width: 1280, height: 800 });
  const { send, on } = browser;
  const log = [];
  const pageErrors = [];
  on('Runtime.consoleAPICalled', p => {
    const text = p.args.map(a => a.value ?? a.description ?? '').join(' ');
    log.push(`[console.${p.type}] ${text}`);
    if (p.type === 'error' || p.type === 'assert') pageErrors.push(text);
  });
  on('Runtime.exceptionThrown', p => {
    const text = p.exceptionDetails.exception?.description || p.exceptionDetails.text;
    log.push(`[exception] ${text}`);
    pageErrors.push(text);
  });
  on('Log.entryAdded', p => log.push(`[${p.entry.level}] ${p.entry.text}`));
  await send('Runtime.enable');
  await send('Log.enable');
  await send('Page.enable');
  await send('Emulation.setDeviceMetricsOverride', { width: 1280, height: 800, deviceScaleFactor: 1, mobile: false });
  await send('Page.navigate', { url: `${pathToFileURL(page).href}#none` });

  // ── helpers ──
  const js = async expression => {
    const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(`page: ${r.exceptionDetails.exception?.description || r.exceptionDetails.text}`);
    return r.result.value;
  };
  const until = async (expression, what, ms = 5000) => {
    for (let t = 0; t < ms; t += 50) { if (await js(expression)) return; await sleep(50); }
    throw new Error(`timed out waiting for ${what}`);
  };
  const press = async (key, { shift = false } = {}) => {
    const k = KEYS[key];
    // CDP's Windows virtual code is portable; native codes differ on macOS.
    const base = { key, code: k.code, windowsVirtualKeyCode: k.keyCode, modifiers: shift ? 8 : 0 };
    await send('Input.dispatchKeyEvent', { type: k.text ? 'keyDown' : 'rawKeyDown', ...base, ...(k.text ? { text: k.text, unmodifiedText: k.text } : {}) });
    await send('Input.dispatchKeyEvent', { type: 'keyUp', ...base });
    await sleep(40);
  };
  const type = async text => { await send('Input.insertText', { text }); await sleep(60); };
  const click = async selector => {
    const r = await callPage(send, selector => {
      const el = document.querySelector(selector); if (!el) return null;
      el.scrollIntoView({ block: 'center' }); const b = el.getBoundingClientRect();
      return { x: b.x + b.width / 2, y: b.y + b.height / 2 };
    }, selector);
    if (!r) throw new Error(`nothing to click: ${selector}`);
    for (const t of ['mousePressed', 'mouseReleased']) await send('Input.dispatchMouseEvent', { type: t, x: r.x, y: r.y, button: 'left', clickCount: 1 });
    await sleep(60);
  };
  const focus = selector => callPage(send, selector => {
    const el = document.querySelector(selector); el?.focus(); return !!el;
  }, selector);
  const active = () => js(`(() => { const a = document.activeElement; return a ? (a.id || a.dataset.accFilter !== undefined && 'filter:' + a.dataset.accFilter || a.dataset.act || a.dataset.tab || a.dataset.rpStep && 'step:' + a.dataset.rpStep || a.dataset.next && 'next' || a.dataset.unlock && 'unlock:' + a.dataset.unlock || a.dataset.about || a.dataset.ql || a.className || a.tagName) : null; })()`);
  const assert = (cond, msg) => { if (!cond) throw new Error(msg); };

  const results = [];
  const test = async (name, fn) => {
    if (process.env.UI_PROGRESS) console.log(`running: ${name}`);
    try { await fn(); results.push({ name, ok: true }); } catch (e) { results.push({ name, ok: false, error: e.message }); }
  };

  await until('typeof tokens !== "undefined" && tokens.size > 0 && historyKeys.size > 0', 'the app to load its demo data', 15000);
  await js('selectToken("demo-yk5")');   // a defined start: first key selected (no demo scene runs with #none)

  await test('CDP arguments remain data, including quotes and script-like text', async () => {
    const samples = ['\"); globalThis.__cdpInjected = true; //', '</script><script>globalThis.__cdpInjected = true</script>',
      '\\u2028\u2028\u2029\n\r\t\\"\''];
    for (const sample of samples) {
      assert(await callPage(send, value => value, sample) === sample, 'argument preserved verbatim');
    }
    assert(await js('globalThis.__cdpInjected === undefined'), 'argument never executed');
  });

  await test('late updates cannot restore a disconnected connection', async () => {
    const count = await js('tokens.size');
    await js('onTokenUpdated({ ...tokens.get("demo-yk5"), id: "retired-connection" })');
    assert(await js('!tokens.has("retired-connection") && tokens.size === ' + count), 'unknown connection ignored');
  });

  await test('device, passkey and OATH fields remain literal DOM text and attributes', async () => {
    const payload = '<img src=x onerror="globalThis.__deviceInjected=true">\'"<&>';
    assert(await callPage(send, payload => {
      const key = {...tokens.get('demo-yk5'), id: payload, history_id: 'dom-probe', product_name: payload,
        mds_description: payload, serial_number: payload, mds_icon: ''};
      const sidebar = sidebarKeyNode(key);
      const passkeys = passkeyGroupNode({rp_id: payload, rp_name: payload}, [{credential_id: payload,
        user_id: payload, user_name: payload, display_name: payload}], {rename: true});
      const oath = oathAccountNode({id: payload, issuer: payload, name: payload, code: payload,
        valid_to: payload, period: payload}, {can_rename: true});
      return [sidebar, passkeys, oath].every(node => !node.querySelector('script, [onerror]')) &&
        sidebar.querySelector('.key-item-name').textContent === payload && sidebar.dataset.id === payload &&
        passkeys.querySelector('.pk-user-name').textContent === payload &&
        passkeys.querySelector('[data-cred]').dataset.cred === payload &&
        oath.querySelector('.pk-user-name').textContent === payload &&
        oath.querySelector('[data-code]').dataset.code === payload && !globalThis.__deviceInjected;
    }, payload), 'untrusted names, IDs, code and timing fields cannot create markup');
  });

  await test('invalid UTF-8 import shows a translated error and never merges data', async () => {
    assert(await js(`(async () => {
      const api = window.pywebview.api, open = api.open_text, originalCall = api.call, toast = showToast;
      let called = false, shown = '';
      try {
        api.open_text = async () => ({ ok: false, code: 'history_encoding', error: 'fallback' });
        api.call = async () => { called = true; };
        showToast = message => { shown = message; };
        await importHistory();
        return !called && shown === t('err.history_encoding') && shown !== 'fallback';
      } finally { api.open_text = open; api.call = originalCall; showToast = toast; }
    })()`), 'file errors reach the UI without calling history_import');
  });

  await test('reviewed service logos link to their owner; runtime MDS icons stay available', async () => {
    assert(await js(`(() => {
      const div = document.createElement('div');
      div.innerHTML = serviceAvatar('github.com');
      return div.querySelector('button')?.dataset.brandUrl === 'https://github.com/' &&
        div.querySelector('img')?.src.startsWith('data:image/svg+xml;base64,') &&
        !serviceAvatar('cloudflare.com').includes('<img') && !serviceAvatar('npmjs.com').includes('<img');
    })()`), 'only reviewed assets embedded, GitHub links to owner');
    assert(await js(`(() => {
      const key = tokens.get('demo-yk5');
      return keyAvatar({...key, mds_icon:'data:image/png;base64,iVBORw0KGgo='}, 48).includes('vendor-badge') &&
        !keyAvatar({...key, mds_icon:'https://example.com/image.png'}, 48).includes('vendor-badge');
    })()`), 'MDS image display retained, remote image rejected');
    await js(`window.__brandOpen = window.pywebview.api.open_url;
      window.__brandOpened = null;
      window.pywebview.api.open_url = url => { window.__brandOpened = url; };
      const host = document.createElement('div'); host.id = 'brand-link-test';
      host.style = 'position:fixed;top:0;right:0;z-index:99999';
      host.innerHTML = serviceAvatar('github.com'); document.body.append(host);`);
    try {
      await click('#brand-link-test button');
      assert(await js('window.__brandOpened === "https://github.com/"'), 'logo click uses external URL bridge');
    } finally {
      await js('document.getElementById("brand-link-test")?.remove(); window.pywebview.api.open_url = window.__brandOpen;');
    }
  });

  await test('RC updates: opt in, persist, recheck, switch off, failed save and package-managed install', async () => {
    await js(`window.__rcOriginalCall = window.pywebview.api.call;
      window.pywebview.api.call = async (method, args) => {
        const response = await window.__rcOriginalCall(method, args);
        if (method === 'check_updates' && appSettings.include_rc_updates) response.data.app = {
          current: '1.8.7-rc.2', latest: '1.8.7-rc.3', newer: true, prerelease: true,
          url: 'https://github.com/FiraSenax/KeyMelier/releases/tag/v1.8.7-rc.3'
        };
        return response;
      };`);
    try {
      await click('#nav-settings');
      assert(await js('!$("include-rc-updates").checked'), 'stable is the default');
      await click('#include-rc-updates');
      await until('appSettings.include_rc_updates && !$("include-rc-updates").disabled', 'saved and rechecked');
      assert(await js('call("get_settings").then(s => s.include_rc_updates === true)'), 'preference saved through bridge');
      assert(await js('!$("update-banner").classList.contains("hidden") && $("update-text").textContent.includes("1.8.7-rc.3")'), 'candidate clearly identified');
      await js('updateFlow = {stage:"ready", platform:"darwin"}');
      await click('#include-rc-updates');
      await until('!appSettings.include_rc_updates && !$("include-rc-updates").disabled', 'stable channel saved');
      assert(await js('updateFlow === null && $("update-banner").classList.contains("hidden")'), 'old RC offer and ready action cleared');
      await js(`window.pywebview.api.call = (method, args) => method === 'set_settings'
        ? Promise.resolve({ok:false, error:'Settings unavailable', code:'settings_locked'})
        : window.__rcOriginalCall(method, args);`);
      await click('#include-rc-updates');
      await until('!$("include-rc-updates").checked && !$("include-rc-updates").disabled', 'failed save rolled back');
      assert(await js('!appSettings.include_rc_updates'), 'failed save does not opt in');
      await js('appSettings.update_managed = true; renderSettingsView()');
      assert(await js('!$("include-rc-updates")'), 'no GitHub channel switch for package-managed installs');
      assert(await js('Object.values(STRINGS).every(s => s["upd.includeRC"] && s["upd.rcHint"] && s["upd.settings"])'), 'translated for every supported language');
    } finally {
      await js('window.pywebview.api.call = window.__rcOriginalCall; call("set_settings", {values:{include_rc_updates:false}}).then(s => { appSettings = s; updateFlow = null; selectToken("demo-yk5"); });');
    }
  });

  await test('unreadable revocation state is translated, visible and cannot open a ready installer', async () => {
    assert(await js(`(() => {
      const original = LANG, app = dataStatus.app, flow = updateFlow;
      try {
        dataStatus.app = {current:'1.8.7', failed:true, code:'update_revocation_state'};
        updateFlow = {stage:'ready', platform:'win32'};
        return Object.keys(STRINGS).every(code => {
          LANG = code;
          renderUpdateBanner();
          return STRINGS[code]['err.update_revocation_state'] &&
            $('update-text').textContent === STRINGS[code]['err.update_revocation_state'] &&
            !$('update-banner').classList.contains('hidden') && $('update-btn').disabled;
        });
      } finally { LANG = original; dataStatus.app = app; updateFlow = flow; renderUpdateBanner(); }
    })()`), 'all languages show the specific recovery error and disable the action');
  });

  await test('unreachable company source explains VPN recovery live in every language and preserves warnings', async () => {
    assert(await js(`(() => {
      const original = LANG, status = dataStatus, key = tokens.get('demo-yk5');
      const name = '<img src=x onerror=alert(1)> Intranet';
      try {
        tokens.set(key.id, {...key, security_status:'UNKNOWN', cve_ids:[], advisories:[]});
        const translated = Object.keys(STRINGS).length === 11 && Object.keys(STRINGS).every(code => {
          LANG = code;
          window.__kmEvent('data_status', {...status, advisories:{...status.advisories,
            policy:[{name, status:'unreachable', count:0}]}});
          const expected = t('chk.policyUnreachable', {names:name});
          return STRINGS[code]['chk.policyUnreachable']?.includes('VPN') &&
            $('check').textContent.includes(expected) && $('sec-advisories').textContent.includes(expected) &&
            !$('check').querySelector('img') && !$('sec-advisories').querySelector('img') &&
            !securityChecks(tokens.get(key.id)).some(c => c.text === t('chk.noVulns'));
        });
        const vulnerable = {...tokens.get(key.id), security_status:'VULNERABLE', mds_status:'REVOKED',
          cve_ids:['CVE-TEST'], advisories:[{id:'CVE-TEST'}]};
        renderSecurityCheck(vulnerable); renderSecurity(vulnerable);
        const retained = $('check').querySelector('.crit') && $('check').querySelector('.warn') &&
          $('sec-advisories').textContent.includes('CVE-TEST') && $('sec-advisories').textContent.includes(name);
        window.__kmEvent('data_status', {...status, advisories:{...status.advisories,
          policy:[{name, status:'ok', count:0}]}});
        const cleared = !$('check').textContent.includes(name) && !$('sec-advisories').textContent.includes(name);
        return !!(translated && retained && cleared);
      } finally { LANG = original; tokens.set(key.id, key); dataStatus = status; renderDataStatus(); render(); }
    })()`), 'overview and security details update immediately, escape names and preserve critical findings');
  });

  await test('expired or unverified MDS explains recovery in all languages', async () => {
    assert(await js(`(() => {
      const original = LANG;
      try {
        return Object.keys(STRINGS).length === 11 && Object.keys(STRINGS).every(code => {
          LANG = code;
          const key = {...tokens.get('demo-yk5'), mds_description:null, mds_status:null,
            mds_authenticator_version:null, mds_legal_header:null, mds_state:'unverified'};
          renderSecurity(key);
          const text = $('sec-mds').textContent;
          return STRINGS[code]['sec.mds.unverified'] && text.includes(STRINGS[code]['sec.mds.unverified']) &&
            !text.includes(t('sec.mds.notFound'));
        });
      } finally { LANG = original; renderSecurity(tokens.get('demo-yk5')); }
    })()`), 'explicit recovery notice, without claiming the AAGUID is absent');
  });

  await test('AAGUID absent from current MDS is distinct from stale evidence', async () => {
    assert(await js(`(() => {
      try {
        renderSecurity({...tokens.get('demo-yk5'), mds_description:null, mds_status:null,
          mds_authenticator_version:null, mds_legal_header:null, mds_state:'not_found'});
        const text = $('sec-mds').textContent;
        if (!text.includes(t('sec.mds.notFound')) || text.includes(t('sec.mds.unverified'))) return false;
        renderSecurity({...tokens.get('demo-yk5'), mds_description:null, mds_state:'current'});
        const current = $('sec-mds').textContent;
        return !current.includes(t('sec.mds.notFound')) && !current.includes(t('sec.mds.unverified'));
      } finally { renderSecurity(tokens.get('demo-yk5')); }
    })()`), 'missing AAGUID is only reported for current metadata');
  });

  // ── 1. Navigation ──
  await test('backup page: coverage, lost key and replacement visible at 1280x800 without scrolling', async () => {
    await click('#nav-backup');
    await until('mainView === "backup" && document.querySelectorAll("#backup-content .bk-card").length === 3', 'backup page');
    const bottoms = await js('[...document.querySelectorAll("#backup-content .bk-card")].map(c => c.getBoundingClientRect().bottom)');
    assert(bottoms.every(b => b <= 800), `cards end at ${bottoms.map(Math.round)}`);
    assert(await js('!!document.querySelector("#backup-content .sync-line [data-act=open-settings]")'), 'sync status line with settings link');
  });
  await test('keyboard: Tab moves through the sidebar, Enter opens a view', async () => {
    await focus('#nav-backup');
    await press('Tab');
    assert(await active() === 'nav-accounts', `focus after Tab: ${await active()}`);
    await press('Tab');
    assert(await active() === 'nav-keys', `focus after 2×Tab: ${await active()}`);
    await press('Tab');
    assert(await active() === 'nav-settings', `focus after 3×Tab: ${await active()}`);
    await press('Enter');
    await until('mainView === "settings"', 'settings view');
    assert(await js('!!$("history-enabled") && !!$("personal-mode") && !!$("bk-remember") && !!$("sync-card")'), 'app settings present');
    await press('Tab', { shift: true });
    assert(await active() === 'nav-keys', `Shift+Tab goes back: ${await active()}`);
  });

  // ── 2. Account filters and search ──
  await test('filters: cards are buttons; Enter filters, Space clears, focus stays', async () => {
    await click('#nav-accounts');
    await until('mainView === "accounts"', 'accounts view');
    const total = await js('document.querySelectorAll("#accounts-content .acc-sub-row").length');
    await focus('#accounts-content [data-acc-filter=""]');
    await press('Tab'); await press('Tab');
    assert(await active() === 'filter:warn', `Tab order of the cards: ${await active()}`);
    await press('Enter');
    await until('accLevel === "warn"', 'warn filter');
    const rows = await js('[...document.querySelectorAll("#accounts-content .acc-sub-row")].map(r => r.className)');
    assert(rows.length > 0 && rows.length < total && rows.every(c => c.includes('acc-warn')), `rows: ${rows}`);
    assert(await js('document.querySelector("[data-acc-filter=warn]").getAttribute("aria-pressed")') === 'true', 'aria-pressed');
    assert(await active() === 'filter:warn', 'focus kept on the card');
    assert(await js('document.querySelector("[data-acc-filter=\\"\\"] b").textContent') === String(total), 'totals unchanged');
    await press(' ');
    await until('accLevel === ""', 'filter cleared by Space');
  });
  await test('search: typing filters together with a category, focus stays; reset; empty state', async () => {
    await click('[data-acc-filter=warn]');
    await click('#acc-search');
    await type('contoso');
    assert(await active() === 'acc-search', `focus while typing: ${await active()}`);
    const txt = await js('document.querySelector(".acc-filter-state").textContent');
    assert(/contoso/.test(txt), `filter state shows the search: ${txt}`);
    const rows = await js('document.querySelectorAll("#accounts-content .acc-sub-row").length');
    assert(rows >= 1, 'matches');
    await type('-nothing-matches');
    await until('!!document.querySelector("#accounts-content .acc-empty [data-acc-reset]")', 'empty state');
    await focus('#accounts-content .acc-empty [data-acc-reset]');
    await press('Enter');
    await until('accLevel === "" && accFilter === ""', 'reset');
    assert(await active() === 'acc-search', 'focus returns to the search');
  });
  await test('risk at a glance: every row has a symbol with text, gaps only on keys in use in risky rows', async () => {
    const rows = await js(`[...document.querySelectorAll('#accounts-content .acc-sub-row')].map(r => ({
      level: [...r.classList].find(c => c.startsWith('acc-') && c !== 'acc-sub-row'),
      badge: r.querySelector('.acc-level .sr-only')?.textContent || '',
      gaps: r.querySelectorAll('td.gap').length }))`);
    assert(rows.length > 0 && rows.every(r => r.badge.length > 0), 'each row names its risk in text');
    assert(rows.filter(r => r.gaps).every(r => r.level === 'acc-crit' || r.level === 'acc-warn'), 'gaps only in risky rows');
    assert(rows.some(r => r.gaps), 'the demo has at least one backup gap');
    const lostGap = await js(`(() => { const lostCol = [...document.querySelectorAll('.acc-table thead th')].findIndex(th => th.classList.contains('lost'));
      return [...document.querySelectorAll('#accounts-content .acc-sub-row')].some(r => r.children[lostCol]?.classList.contains('gap')); })()`);
    assert(!lostGap, 'a lost key is never marked as a place for a backup');
  });
  await test('next step: Enter expands the explanation (aria-expanded), focus stays', async () => {
    await focus('#accounts-content [data-next]');
    await press('Enter');
    await until('document.querySelector("#accounts-content [data-next][aria-expanded=true]") && document.querySelector(".acc-next-row")', 'expanded');
    assert(await active() === 'next', `focus: ${await active()}`);
    assert(await js('getComputedStyle(document.querySelector(".acc-table thead th")).position') === 'sticky', 'sticky header');
    assert(await js('getComputedStyle(document.querySelector(".acc-table th.acc-name")).position') === 'sticky', 'sticky column');
  });

  // ── 3. Menus and dialogs ──
  await test('Advanced menu: arrows, End, Escape returns focus, Enter opens an item', async () => {
    await js('selectToken("demo-yk5"); switchTab("overview")');
    await focus('#tab-more-btn');
    await press('ArrowDown');
    assert(await js('!$("tab-more-menu").classList.contains("hidden")'), 'menu open');
    const first = await active();
    await press('ArrowDown');
    assert(await active() !== first, 'ArrowDown moves');
    await press('End');
    assert(await active() === 'details', `End: ${await active()}`);
    await press('Escape');
    assert(await js('$("tab-more-menu").classList.contains("hidden")') && await active() === 'tab-more-btn', 'Escape closes, focus back');
    await press('ArrowDown'); await press('End');
    await press('Enter');
    await until('activeTab === "details" && $("tab-more-menu").classList.contains("hidden")', 'details tab via keyboard');
  });
  await test('actions menu (⋯): opens by keyboard, Escape returns focus', async () => {
    await js('switchTab("overview")');
    await focus('#key-actions-btn');
    await press('ArrowDown');
    assert(await active() === 'export-btn', `focus: ${await active()}`);
    await press('Escape');
    assert(await js('$("key-actions-menu").classList.contains("hidden")') && await active() === 'key-actions-btn', 'closed, focus back');
  });
  await test('unlock dialog: keyboard opens it, focus stays inside, Escape cancels without an unlock, retry works', async () => {
    await js('window.__demoCalls.length = 0');
    await focus('[data-unlock="demo-yk5"]');
    await press('Enter');
    await until('!$("quick-unlock").classList.contains("hidden")', 'dialog opened by keyboard');
    assert(await js('$("quick-unlock").contains(document.activeElement)'), 'focus inside');
    for (let i = 0; i < 6; i++) await press('Tab');
    assert(await js('$("quick-unlock").contains(document.activeElement)'), 'Tab stays inside the dialog');
    await press('Escape');
    await until('$("quick-unlock").classList.contains("hidden")', 'closed');
    assert(await active() === 'unlock:demo-yk5', `focus returned to the lock: ${await active()}`);
    const DEVICE = '["unlock","read_contents","passkeys","passkeys_probe","oath","openpgp","piv","otp","pin_status"]';
    assert(await js(`!window.__demoCalls.some(c => ${DEVICE}.includes(c))`), `no device call after a cancel: ${await js('window.__demoCalls')}`);
    await press('Enter');                                  // open again, this time cancel with the button
    await until('!!document.querySelector("#quick-unlock [data-ql=cancel]")', 'dialog with cancel button');
    await click('#quick-unlock [data-ql=cancel]');
    await until('$("quick-unlock").classList.contains("hidden")', 'closed by the button');
    assert(await js(`!window.__demoCalls.some(c => ${DEVICE}.includes(c))`), 'no device call after the cancel button');
    await focus('[data-unlock="demo-yk5"]');
    await press('Enter');                                  // try again
    await until('!!document.querySelector("#quick-unlock .ql-pin")', 'dialog again');
    await focus('#quick-unlock .ql-pin');
    await type('123456');
    await press('Enter');
    await until('$("quick-unlock").classList.contains("hidden")', 'unlocked and closed');
    const calls = await js('window.__demoCalls.filter(c => c === "unlock" || c === "read_contents")');
    assert(JSON.stringify(calls) === '["unlock","read_contents"]', `exactly one unlock, then reading: ${calls}`);
  });
  await test('late PIN success or failure cannot replace another dialog; duplicate submit is ignored', async () => {
    await js(`(() => {
      window.__savedCall = window.pywebview.api.call;
      window.__pinCalls = 0;
      window.__pinCancels = 0;
      window.pywebview.api.call = (method, args) => {
        if (method === 'unlock_cancel') window.__pinCancels++;
        if (method === 'unlock') {
          window.__pinCalls++;
          return new Promise(resolve => { window.__finishPin = resolve; });
        }
        return window.__savedCall(method, args);
      };
      unlockedUntil.delete('demo-yk5'); renderSidebar();
    })()`);
    for (const ok of [true, false]) {
      await click('[data-unlock="demo-yk5"]');
      await focus('#quick-unlock .ql-pin'); await type('123456'); await press('Enter');
      await until('!!window.__finishPin', 'pending PIN request');
      const before = await js('window.__pinCalls');
      await js('quickUnlockSubmit()');
      assert(await js('window.__pinCalls') === before, 'no duplicate request');
      await click('#quick-unlock [data-ql=cancel]');
      assert(await js('window.__pinCancels') === (ok ? 1 : 2), 'closing a pending PIN request cancels it at the backend');
      await click('[data-unlock="demo-t2"]');
      await js(`window.__finishPin(${JSON.stringify(ok ? {ok:true,data:{ttl:300}} : {ok:false,code:'pin_invalid',error:'Old PIN error'})})`);
      await sleep(100);
      assert(await js('quickUnlock?.id === "demo-t2" && !$("quick-unlock").classList.contains("hidden")'), 'new dialog survives late response');
      assert(await js('!document.querySelector("#quick-unlock .field-error")'), 'old error does not leak into new dialog');
      await press('Escape');
      await js('window.__finishPin = null');
    }
    await js('window.pywebview.api.call = window.__savedCall; markUnlocked("demo-yk5",300)');
  });
  await test('a click beside the dialog never hides a running search or PIN check; a wrong PIN after closing is reported', async () => {
    await js(`(() => {
      window.__savedCall = window.pywebview.api.call;
      window.__pending = {};
      window.pywebview.api.call = (m, a) => (m === 'passkeys_probe' || m === 'unlock')
        ? new Promise(resolve => { window.__pending[m] = resolve; }) : window.__savedCall(m, a);
      unlockedUntil.delete('demo-t2'); renderSidebar(); return true; })()`);
    const backdrop = `$('quick-unlock').dispatchEvent(new MouseEvent('click', { bubbles: true })), true`;
    await js('openProbe("demo-t2")');
    await click('#quick-unlock button[type=submit]');
    await until('!!window.__pending.passkeys_probe', 'search running');
    await js(backdrop);
    assert(await js('!$("quick-unlock").classList.contains("hidden") && !!document.querySelector("#quick-unlock [data-ql=stop]")'),
      'the running search keeps its dialog and Stop button');
    await js('window.__pending.passkeys_probe({ ok: true, data: { found: [], complete: true } })');
    await until('$("quick-unlock").classList.contains("hidden")', 'search finished');

    await js('quickLockToggle("demo-t2")');
    await until('!!document.querySelector("#quick-unlock .ql-pin")', 'PIN dialog');
    await focus('#quick-unlock .ql-pin');
    await type('000000');
    await press('Enter');
    await until('!!window.__pending.unlock', 'PIN check running');
    await js(backdrop);
    assert(await js('!$("quick-unlock").classList.contains("hidden")'), 'a click beside it does not hide the PIN check');
    await click('#quick-unlock [data-ql=cancel]');                 // closing explicitly is still possible
    await js(`window.__pending.unlock({ ok: false, code: 'pin_invalid', retries: 6, error: 'Wrong PIN.' })`);
    await until('[...document.querySelectorAll(".toast")].some(e => /6/.test(e.textContent))', 'the used attempt is reported');
    await js('window.pywebview.api.call = window.__savedCall; true');
  });
  await test('function test asks for PIN from backend needs_pin', async () => {
    await js(`(() => {
      window.__savedCall = window.pywebview.api.call;
      window.pywebview.api.call = (m,a) => m === 'function_test_info'
        ? Promise.resolve({ok:true,data:{needs_pin:true}}) : window.__savedCall(m,a);
      selectToken('demo-yk5'); switchTab('overview');
      return loadFunctionTest(tokens.get('demo-yk5'));
    })()`);
    assert(await js('!!document.querySelector("#ft-card .ft-pin")'), 'PIN input visible before the test');
    await js('window.pywebview.api.call = window.__savedCall');
  });
  await test('function test keeps the form closed until a busy device reports its algorithms', async () => {
    assert(await js(`(async () => {
      const api = window.pywebview.api;
      const original = api.call;
      let attempts = 0, tests = 0;
      const token = tokens.get('demo-yk5');
      selectToken(token.id);
      try {
        api.call = (method, args) => {
          if (method === 'function_test') { tests++; return Promise.resolve({ok:false}); }
          if (method !== 'function_test_info') return original(method, args);
          return Promise.resolve(++attempts === 1
            ? {ok:false, error:'Busy', code:'busy'}
            : {ok:true, data:{algorithms:[-7,-48], needs_pin:true}});
        };
        await loadFunctionTest(token);
        const card = $('ft-card');
        const blocked = !card.querySelector('form') && !card.textContent.includes('ES256')
          && functionTests.get(token.id).waiting && card.textContent.includes(t('pin.retry'));
        await runFunctionTest();
        card.querySelector('button').click();
        await new Promise(r => setTimeout(r,0));
        return blocked && !tests && attempts === 2 && !!card.querySelector('.ft-pin')
          && card.querySelector('select').textContent.includes('ML-DSA-44');
      } finally { api.call = original; }
    })()`), 'busy indication followed by an explicit capability retry without starting a test');
  });
  await test('function test sends the selected PQ algorithm and binds progress and results to the device', async () => {
    assert(await js(`(async () => {
      const api = window.pywebview.api;
      const original = api.call;
      let resolveTest;
      const requests = [];
      api.call = (method, args) => {
        if (method === 'function_test_info') return Promise.resolve({ok:true, data:{algorithms:[-7,-48,-49,-50]}});
        if (method === 'function_test') { requests.push(args); return new Promise(r => resolveTest = r); }
        return original(method,args);
      };
      try {
        const token = tokens.get('demo-yk5');
        selectToken(token.id);
        await loadFunctionTest(token);
        const card = $('ft-card');
        const select = card.querySelector('select');
        if (select.value !== '-7' || select.options[3].textContent !== 'ML-DSA-87') return false;
        select.value = '-49';
        select.dispatchEvent(new Event('change', {bubbles:true}));
        card.querySelector('form').requestSubmit();
        await loadFunctionTest(token);
        await runFunctionTest();
        EVENT_HANDLERS.test_touch({id:token.id, step:'sign_in'});
        const progress = card.textContent;
        selectToken('demo-t2');
        await loadFunctionTest(tokens.get('demo-t2'));
        resolveTest({ok:true,data:{ok:true,algorithm:-49,seconds:1,steps:[]}});
        await new Promise(r => setTimeout(r,0));
        return requests.length === 1 && requests[0].algorithm === -49 && requests[0].token_id === token.id
          && progress.includes('ML-DSA-65') && progress.includes(t('ft.step.signIn'))
          && !card.querySelector('.att-summary') && functionTests.get(token.id).results.get(-49).ok;
      } finally {
        api.call = original;
        selectToken('demo-yk5');
      }
    })()`), 'explicit selection, one request, correct sign-in step and isolated result');
  });
  await test('fingerprint key: the dialog waits for the finger first; PIN instead and Escape stop the wait; no automatic retry; blocked falls back to the PIN', async () => {
    // demo-t2 plays a key with an enrolled fingerprint; the test answers for its sensor
    await js(`(() => {
      tokens.get('demo-t2').options.uv = true; unlockedUntil.delete('demo-t2'); renderSidebar();
      window.__demoCalls.length = 0;
      window.__demoUv = () => new Promise((resolve, reject) => { window.__uvPending = { resolve, reject }; });
      window.__demoUvCancel = () => window.__uvPending?.reject(Object.assign(new Error('Cancelled.'), { demo: { code: 'cancelled' } }));
      window.__uvFail = code => window.__uvPending.reject(Object.assign(new Error(code), { demo: { code } }));
      return true; })()`);
    const count = m => js(`window.__demoCalls.filter(c => c === ${JSON.stringify(m)}).length`);
    const waiting = '!!document.querySelector("#quick-unlock .uv-wait")';
    await click('[data-unlock="demo-t2"]');
    await until(waiting, 'the dialog waiting for a finger');
    assert(await js('!document.querySelector("#quick-unlock .ql-pin")'), 'no PIN field while waiting for the finger');
    assert(await count('unlock') === 1, 'the fingerprint request started once');
    await press('Escape');                                    // closing stops the wait on the key
    await until('$("quick-unlock").classList.contains("hidden")', 'closed by Escape');
    assert(await count('unlock_cancel') === 1, 'Escape cancelled the fingerprint request');

    await click('[data-unlock="demo-t2"]');
    await until(waiting, 'waiting again');
    await click('#quick-unlock [data-ql=pin]');               // switch to the PIN
    await until('!!document.querySelector("#quick-unlock .ql-pin")', 'PIN field after the switch');
    assert(await count('unlock_cancel') === 2, 'the switch cancelled the fingerprint request');
    await sleep(150);
    assert(await js('!document.querySelector("#quick-unlock .field-error")'), 'the own cancel shows no error');

    await click('#quick-unlock [data-ql=uv]');                // and back to the finger
    await until(waiting, 'waiting after switching back');
    await js('window.__uvFail("uv_invalid")');
    await until('!!document.querySelector("#quick-unlock .field-error")', 'not recognised message');
    await sleep(300);
    assert(await count('unlock') === 3, `no automatic retry: ${await count('unlock')} unlock calls`);
    await click('#quick-unlock button[type=submit]');         // deliberate retry
    await until(waiting, 'waiting after the retry');
    assert(await count('unlock') === 4, 'exactly one new request for one retry');
    await js('window.__uvFail("uv_blocked")');
    await until('!!document.querySelector("#quick-unlock .ql-pin")', 'blocked: PIN field');
    assert(/PIN/.test(await js('$("quick-unlock").querySelector(".field-error")?.textContent || ""')), 'blocked says to use the PIN');
    await press('Escape');
    await until('$("quick-unlock").classList.contains("hidden")', 'closed');

    await js('window.__demoUv = null; window.__demoCalls.length = 0');   // a recognised finger
    await click('[data-unlock="demo-t2"]');
    await until('$("quick-unlock").classList.contains("hidden") && isUnlocked("demo-t2")', 'unlocked by the finger');
    await until('window.__demoCalls.includes("read_contents")', 'contents read after the unlock');
    await js(`(() => { delete tokens.get('demo-t2').options.uv; unlockedUntil.delete('demo-t2'); renderSidebar(); return true; })()`);
  });
  await test('reading: a key pulled out mid-read shows an error with the next step, never success', async () => {
    await js(`(() => { const real = window.pywebview.api.call;
      window.__realCall = real;
      window.pywebview.api.call = async (m, a) => m === 'read_contents'
        ? { ok: true, data: { sites: null, oath: null, openpgp: null, piv: null, failed: ['passkeys'], removed: true } }
        : real(m, a); })()`);
    await js('document.querySelectorAll("#toast-container .toast").forEach(t => t.remove())');
    await js('selectToken("demo-yk5"); switchTab("overview")');
    await click('#read-btn');                               // the key is still unlocked from the test above
    await until('document.querySelector("#toast-container .toast")', 'a message');
    const toast = await js('[...document.querySelectorAll("#toast-container .toast")].map(t => t.className + " | " + t.textContent)');
    assert(toast.length === 1 && toast[0].includes('error') && /removed|abgezogen/.test(toast[0]), `message: ${toast}`);
    assert(await js('!$("read-btn").disabled'), 'button usable again');
    await js('window.pywebview.api.call = window.__realCall');
  });
  await test('reading: a supported but locked passkey area reports an incomplete read, never success', async () => {
    await js(`(() => { const real = window.pywebview.api.call;
      window.__realCall = real;
      window.pywebview.api.call = async (m, a) => m === 'read_contents'
        ? { ok: true, data: { sites: null, oath: 0, openpgp: null, piv: null, failed: ['passkeys'], removed: false } }
        : real(m, a); })()`);
    await js('document.querySelectorAll("#toast-container .toast").forEach(t => t.remove())');
    await click('#read-btn');
    await until('document.querySelector("#toast-container .toast")', 'incomplete read message');
    const toast = await js('[...document.querySelectorAll("#toast-container .toast")].map(t => t.className + " | " + t.textContent)');
    assert(toast.length === 1 && toast[0].includes('error') && /passkey/i.test(toast[0]), `message: ${toast}`);
    assert(!/removed|abgezogen/.test(toast[0]), 'a locked area is not reported as a removal');
    assert(await js('!$("read-btn").disabled'), 'a fresh read remains available');
    await js('window.pywebview.api.call = window.__realCall');
  });
  await test('passkey search on a FIDO 2.0 key: cancelling the PIN/search dialog calls nothing on the key', async () => {
    // simulate a FIDO 2.0 key (no credential management) with the second demo key
    await js(`(() => { const t = tokens.get("demo-t2"); t.options = { rk: true, up: true, clientPin: true };
      window.__demoCalls.length = 0; selectToken("demo-t2"); switchTab("overview"); })()`);
    assert(await js('!canManage(tokens.get("demo-t2"))'), 'simulated key without credential management');
    await click('#read-btn');
    await until('!$("quick-unlock").classList.contains("hidden")', 'search dialog');
    await press('Escape');
    await until('$("quick-unlock").classList.contains("hidden")', 'closed');
    assert(await js('!window.__demoCalls.includes("passkeys_probe")'), `no search started: ${await js('window.__demoCalls')}`);
  });
  await test('About dialog: Enter opens, Tab stays inside, Escape returns focus', async () => {
    await focus('#about-open');
    await press('Enter');
    await until('!$("about-dialog").classList.contains("hidden")', 'about open');
    assert(await active() === 'close', `initial focus: ${await active()}`);
    for (let i = 0; i < 8; i++) await press('Tab');
    assert(await js('$("about-dialog").contains(document.activeElement)'), 'focus trapped');
    await press('Escape');
    await until('$("about-dialog").classList.contains("hidden")', 'closed');
    assert(await active() === 'about-open', `focus back: ${await active()}`);
  });

  // ── 4. Guided key replacement ──
  await test('replacement: steps by keyboard, open-only by Space, tick vs. technical check, cancel asks first', async () => {
    // set up through the bridge, as the real app would: replacement a1 -> b2 with two ticks
    await js(`(async () => {
      const kid = 'a1a1a1a1a1a1a1a1';
      let sum = await call('history_replace', { kid, new_kid: 'b2b2b2b2b2b2b2b2' });
      for (const item of ['pk:bitwarden.com|erika@example.com', 'pk:github.com|erika'])
        sum = await call('history_replace_done', { kid, item, done: true });
      historyKeys.set(kid, sum);
      showReplaceView(kid); })()`);
    assert(await js('replaceStep') === 2, 'opens at step 2');
    await focus('[data-rp-step="3"]');
    await press('Enter');
    await until('replaceStep === 3 && document.querySelectorAll("#replace-content [data-rp-item]").length > 0', 'step 3');
    const unproven = await js('[...document.querySelectorAll("#replace-content li")].find(li => li.textContent.includes("bitwarden.com"))?.querySelectorAll(".rp-chip.warn").length');
    assert(unproven >= 2, 'ticked but not found stays marked (not found + not verified)');
    const all = await js('document.querySelectorAll("#replace-content li").length');
    await focus('#rp-open-only');
    await press(' ');
    await until(`document.querySelectorAll("#replace-content li").length === ${all - 1}`, 'open only hides the one complete entry');
    await js('window.__demoCalls.length = 0');
    await focus('#replace-content [data-rp-item]:not(:checked)');
    await press(' ');
    await until('window.__demoCalls.includes("history_replace_done")', 'tick saved');
    await focus('[data-rp-step="4"]');
    await press('Enter');
    await until('replaceStep === 4', 'summary');
    await js('showBackupView()');
    await focus('#backup-content [data-act="rp-cancel-ask"]');
    await press('Enter');
    assert(await active() === 'rp-cancel-no', `safe default focused: ${await active()}`);
    await press('Tab');
    assert(await active() === 'rp-cancel-yes', `next: ${await active()}`);
    await press('Enter');
    await until('!historyKeys.get("a1a1a1a1a1a1a1a1").replace', 'progress forgotten');
  });

  // ── 5. Passkeys ──
  await test('passkeys: typing into the search keeps focus and caret; Backspace restores the list', async () => {
    await js('selectToken("demo-yk5"); switchTab("passkeys")');
    await until('!!$("pk-search")', 'passkey list');
    const all = await js('document.querySelectorAll("#pk-content .pk-item").length');
    await click('#pk-search');
    await type('git');
    assert(await active() === 'pk-search' && await js('$("pk-search").selectionStart') === 3, 'focus and caret kept');
    assert(await js('document.querySelectorAll("#pk-content .pk-item").length') < all, 'filtered');
    for (let i = 0; i < 3; i++) await press('Backspace');
    assert(await js('document.querySelectorAll("#pk-content .pk-item").length') === all, 'all again');
  });

  await test('passkeys: full identifiers are escaped, wrap and copy without truncation', async () => {
    await js(`(() => {
      window.__originalCopy = window.pywebview.api.copy_text;
      window.pywebview.api.copy_text = async text => { window.__copiedId = text; return true; };
      const c = pkState.rps[0].credentials[0];
      c.credential_id = 'credential-'.repeat(100); c.user_id = '<img src=x onerror=alert(1)>';
      renderPasskeys();
    })()`);
    try {
      await click('#pk-content .pk-details summary');
      assert(await js(`document.querySelector('#pk-content .pk-identifier code').textContent === 'credential-'.repeat(100)`), 'full credential ID shown');
      assert(await js(`!document.querySelector('#pk-content .pk-identifier img')`), 'user ID escaped');
      assert(await js(`document.documentElement.scrollWidth <= innerWidth`), 'no horizontal overflow');
      await click('#pk-content [data-act=copy-credential]');
      await until(`window.__copiedId === 'credential-'.repeat(100)`, 'full credential ID copied');
      await click('#pk-content [data-act=copy-user]');
      await until(`window.__copiedId === '<img src=x onerror=alert(1)>'`, 'full user ID copied');
    } finally {
      await js('window.pywebview.api.copy_text = window.__originalCopy');
    }
  });

  await test('QR import: preview only, cancellation keeps fields, late results cannot reach another key', async () => {
    await js('selectToken("demo-yk5"); switchTab("oath")');
    await until(`!!document.querySelector('#oath-content [data-act=show-add]')`, 'authenticator loaded');
    await click('#oath-content [data-act=show-add]');
    await js(`(() => {
      window.__demoCalls.length = 0;
      window.pywebview.api.read_oath_qr = async () => ({ ok: true, data: {
        issuer: '<img src=x>', name: 'QR account', secret: 'TESTSECRET', oath_type: 'HOTP',
        algorithm: 'SHA256', digits: 8, period: 30, counter: 123456
      }});
    })()`);
    await click('#oath-content [data-act=import-qr]');
    await until(`document.querySelector('.oath-name').value === 'QR account'`, 'QR preview filled');
    assert(await js(`document.querySelector('.oath-secret').type === 'password'`), 'secret masked');
    assert(await js(`document.querySelector('.oath-counter').value === '123456' && !document.querySelector('.oath-counter-field').hidden`), 'HOTP counter preserved and visible');
    assert(await js(`getComputedStyle(document.querySelector('.oath-period-field')).display === 'none' && getComputedStyle(document.querySelector('.oath-counter-field')).display !== 'none'`), 'only the HOTP field is actually visible');
    assert(await js(`document.querySelector('.oath-algorithm').value === 'SHA256' && document.querySelector('.oath-digits').value === '8'`), 'algorithm and digits preserved');
    assert(await js(`!window.__demoCalls.includes('oath_add')`), 'preview did not add an account');
    await js('window.pywebview.api.read_oath_qr = async () => ({ok: true, data: null})');
    await click('#oath-content [data-act=import-qr]');
    await until(`!document.querySelector('[data-act=import-qr]').disabled`, 'cancel settled');
    assert(await js(`document.querySelector('.oath-name').value === 'QR account'`), 'cancel kept existing inputs');
    await js(`window.pywebview.api.read_oath_qr = () => new Promise(resolve => { window.__resolveQr = resolve; })`);
    await click('#oath-content [data-act=import-qr]');
    await js('selectToken("demo-t2")');
    await js(`window.__resolveQr({ok: true, data: {name:'LATE SECRET', secret:'LATE SECRET'}})`);
    await sleep(60);
    assert(await js(`![...document.querySelectorAll('input')].some(e => e.value.includes('LATE SECRET'))`), 'late response discarded');
    assert(await js(`!window.__demoCalls.includes('oath_add')`), 'no write to either key');
    await js('delete window.pywebview.api.read_oath_qr; selectToken("demo-yk5"); switchTab("overview")');
  });

  await test('introduction: shown on first start, keyboard steps, storage choice applied, Escape skips, reopen from About', async () => {
    await js(`(() => { window.__demoCalls.length = 0; appSettings.onboarding_done = false; document.activeElement.blur(); maybeStartOnboarding(); })()`);
    await until('!$("onboarding").classList.contains("hidden")', 'introduction open');
    assert(await js('document.activeElement.dataset.ob') === 'next', 'focus on Next');
    await press('Enter');
    await until('onboarding?.step === 2', 'step 2');
    await focus('#onboarding input[value=nothing]');
    await press(' ');
    assert(await js('onboarding.store') === 'nothing', 'choice by keyboard');
    await focus('#onboarding [data-ob=next]');
    await press('Enter');
    await until('onboarding?.step === 3', 'step 3');
    assert(await js('appSettings.history_enabled === false && appSettings.remember_sites === false'), 'storage switched off');
    assert(await js('/notarized|notarisiert/i.test($("onboarding").textContent)'), 'macOS demo build: says it is not notarized');
    await press('Tab', { shift: true }); await press('Tab', { shift: true }); await press('Tab', { shift: true }); await press('Tab', { shift: true });
    assert(await js('$("onboarding").contains(document.activeElement)'), 'focus stays inside');
    await press('Escape');
    await until('$("onboarding").classList.contains("hidden") && appSettings.onboarding_done === true', 'skipped and remembered');
    assert(await js('!window.__demoCalls.some(c => ["unlock","read_contents","passkeys","pin_update"].includes(c))'), 'nothing done on a key');
    await js('call("set_settings", { values: { history_enabled: true, remember_sites: true } }).then(s => { appSettings = s; })');
    await focus('#about-open'); await press('Enter');
    await until('!$("about-dialog").classList.contains("hidden")', 'about');
    await focus('#about-dialog [data-about=intro]'); await press('Enter');
    await until('!$("onboarding").classList.contains("hidden") && onboarding.step === 1', 'introduction reopened');
    await press('Escape');
    await until('$("onboarding").classList.contains("hidden")', 'closed again');
  });
  await test('introduction on Windows explains admin rights and the unsigned build', async () => {
    await js('appSettings.platform = "win32"; appSettings.build = { signed: false }; openOnboarding(); onboarding.step = 3; renderOnboarding();');
    const text = await js('$("onboarding").textContent');
    assert(/administrator/i.test(text) && /SmartScreen/.test(text) && /SHA256SUMS/.test(text), text.slice(0, 200));
    await js('appSettings.build = { signed: true }; renderOnboarding();');
    assert(!(await js('/SmartScreen/.test($("onboarding").textContent)')), 'no unsigned warning for a signed build');
    await press('Escape');
    await js('appSettings.platform = "darwin"; appSettings.build = { signed: false, notarized: false };');
  });
  await test('Linux: introduction explains device access, pcscd and the keyring; empty screen hints at udev', async () => {
    await js('appSettings.platform = "linux"; appSettings.build = { signed: false }; openOnboarding(); onboarding.step = 3; renderOnboarding();');
    const text = await js('$("onboarding").textContent');
    assert(/udev/.test(text) && /pcscd/.test(text) && /Secret Service/.test(text) && /SHA256SUMS/.test(text), text.slice(0, 300));
    assert(!/administrator|SmartScreen|notarized/i.test(text), 'no Windows/macOS notes on Linux');
    await press('Escape');
    await js(`$('empty-linux').classList.toggle('hidden', appSettings.platform !== 'linux')`);
    assert(/udev/.test(await js('$("empty-linux").textContent')), 'hint on the empty screen');
    await js('appSettings.platform = "darwin"; appSettings.build = { signed: false, notarized: false }; $("empty-linux").classList.add("hidden");');
  });
  await test('reopened introduction keeps a mixed storage setting; double click on Next skips no step', async () => {
    await js('appSettings.history_enabled = true; appSettings.remember_sites = false; window.__demoCalls.length = 0; openOnboarding();');
    assert(await js('!document.querySelector("#onboarding input[name=ob-store]:checked")'), 'mixed setting: neither option preselected');
    await click('#onboarding [data-ob=next]');
    await click('#onboarding [data-ob=next]');
    await until('onboarding?.step === 3', 'step 3');
    assert(await js('!window.__demoCalls.includes("set_settings")'), 'nothing changed without a choice');
    await js('onboardingAction("back")');
    await until('onboarding?.step === 2', 'back on step 2');
    await js('document.querySelector("#onboarding input[value=nothing]").click()');
    await js('onboardingAction("next"); onboardingAction("next");');   // double click while saving
    await until('onboarding && !onboarding.busy', 'saved');
    assert(await js('onboarding.step') === 3, 'the platform notes are not skipped');
    assert(await js('appSettings.remember_sites === false && appSettings.history_enabled === false'), 'the chosen setting applied');
    await press('Escape');
    await js('appSettings.history_enabled = true; appSettings.remember_sites = true;');
  });
  await test('PIN on several keys: Stop and Skip wait while a key is being changed', async () => {
    await js('keysPin = { step: "run", selected: ["demo-yk5", "demo-t2"], newPin: "123456", index: 0, results: {}, error: null, busy: true }; showKeysView();');
    await until('!!document.querySelector("#kpin [data-act=kpin-skip]")', 'assistant');
    assert(await js('document.querySelector("#kpin [data-act=kpin-skip]").disabled && document.querySelector("#kpin [data-act=kpin-stop]").disabled'), 'disabled while busy');
    await js('keysAction("kpin-skip"); keysAction("kpin-stop");');
    assert(await js('keysPin.index === 0 && keysPin.step === "run"'), 'ignored while busy');
    await js('keysPin = null; renderPanel();');
  });
  await test('inventory export: JSON and CSV with filters, saved privately', async () => {
    await js('showSettingsView()');
    await until('!!$("inventory-card")', 'export card');
    await click('#inventory-card [data-act=inv-export]');
    await until('window.__lastSave?.name?.endsWith(".json")', 'JSON saved');
    const json = await js('JSON.parse(window.__lastSave.text)');
    assert(json.format === 'keymelier-inventory' && json.keys.length >= 3 && json.accounts.length > 0, 'complete JSON');
    assert(await js('window.__lastSave.priv === true'), 'saved readable only by the user');
    await js('$("inv-format").value = "csv"; $("inv-key").value = "b2b2b2b2b2b2b2b2"; $("inv-level").value = "warn";');
    await click('#inventory-card [data-act=inv-export]');
    await until('window.__lastSave?.name?.endsWith(".csv")', 'CSV saved');
    const csv = await js('window.__lastSave.text');
    assert(csv.startsWith('\ufeff"key"') && csv.split('\r\n').slice(1, -1).every(l => l.startsWith('"Backup key"')), 'only the chosen key');
  });
  await test('manual retry restores an advertised smart card reader without blocking FIDO', async () => {
    const result = await callPage(send, async () => {
      const api = window.pywebview.api, original = api.call;
      const id = 'reader-retry', token = { ...tokens.get('demo-yk5'), id };
      const calls = [];
      let respond;
      const next = () => new Promise(r => setTimeout(r, 0));
      const button = () => $('caps').querySelector('[data-retry-card]');
      try {
        api.call = (method, args) => {
          if (method !== 'card_apps' || args.token_id !== id) return original(method, args);
          calls.push(args);
          return new Promise(r => { respond = data => r({ok:true, data}); });
        };
        tokens.set(id, token);
        selectToken(id);
        switchTab('overview');
        respond({reader:false, apps:{}, code:'no_card', expected_reader:true});
        await next();
        if (!button() || !button().offsetWidth || !$('caps').textContent.includes(t('err.no_card'))
            || keyCapabilities(token).find(c => c.area === 'piv').state !== 'unknown'
            || !tabAllowed(token, 'security') || tabAllowed(token, 'piv')) return 'visibility';
        button().focus();
        button().click();
        if (document.activeElement !== button() || button().getAttribute('aria-disabled') !== 'true') return 'pending';
        button().click();
        respond({reader:false, apps:{}, code:'not_found', expected_reader:true});
        await next();
        if (calls.length !== 2 || button().getAttribute('aria-disabled') !== 'false') return 'retry after failure';
        button().click();
        respond({reader:true, apps:{piv:true}});
        await next();
        if (calls.length !== 3 || button() || !tabAllowed(token, 'piv')
            || document.activeElement !== $('caps').querySelector('summary')) return 'recovery';
        return 'ok';
      } finally {
        api.call = original;
        selectToken('demo-yk5');
        onTokenDisconnected({id});
      }
    });
    assert(result === 'ok', result);
  });
  await test('reader retry respects the automatic limit, legacy responses and disconnects', async () => {
    const result = await callPage(send, async () => {
      const api = window.pywebview.api, original = api.call;
      const timer = window.setTimeout, scheduled = [];
      const id = 'reader-busy', token = { ...tokens.get('demo-yk5'), id };
      const busy = {reader:true, apps:{}, code:'busy', expected_reader:true};
      let calls = 0, answer = busy;
      const next = () => new Promise(r => timer(r,0));
      const load = () => { cardApps.delete(id); return loadCardApps(token); };
      try {
        window.setTimeout = (fn, ms, ...args) => ms === 4000 ? scheduled.push(fn) : timer(fn,ms,...args);
        api.call = async (method, args) => {
          if (method !== 'card_apps' || args.token_id !== id) return original(method,args);
          calls++;
          return {ok:true, data:await answer};
        };
        tokens.set(id, token);
        await load();
        for (let n = 1; n <= 3; n++) {
          if (scheduled.length !== 1 || calls !== n || cardWarning.has(id)) return 'automatic retries';
          scheduled.shift()();
          await next();
        }
        if (calls !== 4 || scheduled.length || cardWarning.get(id) !== 'failed'
            || $('caps').querySelector('[data-retry-card]')) return 'limit or wrong selected key';
        answer = {reader:false, apps:{}, code:'no_card'};
        await load();
        if (cardWarning.has(id) || scheduled.length) return 'legacy';
        answer = busy;
        cardRetries.delete(id);
        await load();
        const before = calls;
        onTokenDisconnected({id});
        scheduled.shift()();
        await next();
        if (calls !== before || cardApps.has(id) || cardRetries.has(id)) return 'stale timer';
        tokens.set(id, token);
        let resolve;
        answer = new Promise(r => { resolve = r; });
        const pending = load();
        onTokenDisconnected({id});
        resolve(busy);
        await pending;
        if (cardApps.has(id) || cardRetries.has(id) || cardWarning.has(id) || scheduled.length) return 'stale reply';
        return 'ok';
      } finally {
        window.setTimeout = timer;
        api.call = original;
        if (tokens.has(id)) onTokenDisconnected({id});
      }
    });
    assert(result === 'ok', result);
  });
  await test('what this key can do: every area with a state; a FIDO 2.0 key says passkeys work by search only', async () => {
    await js('selectToken("demo-yk5"); switchTab("overview")');
    await until('!$("caps").classList.contains("hidden")', 'capability card');
    const caps = await js('keyCapabilities(tokens.get("demo-yk5"))');
    assert(caps.length === 8 && caps.find(c => c.area === 'passkeys').state === 'full', JSON.stringify(caps));
    await focus('#caps summary'); await press('Enter');
    assert(await js('$("caps").querySelector("details").open'), 'opens by keyboard');
    assert(await js('$("caps").querySelectorAll(".cap-list li").length') === 8, 'eight areas listed');
    await js(`(() => { const t2 = tokens.get("demo-t2"); t2.options = { rk: true, clientPin: true }; t2.fido2_versions = ["FIDO_2_0"]; })()`);
    assert(await js('keyCapabilities(tokens.get("demo-t2")).find(c => c.area === "passkeys").state') === 'partial', 'FIDO 2.0: partly');
    const msg = await js(`errorMessage(Object.assign(new Error('x'), { data: { code: 'unsupported', reason: 'passkey_rename' } }))`);
    assert(/FIDO 2.1/.test(msg), `specific reason instead of a generic "cannot": ${msg}`);
    const generic = await js(`errorMessage(Object.assign(new Error('x'), { data: { code: 'unsupported' } }))`);
    assert(generic.length > 0, 'still a message without a reason');
  });
  await test('all keys: table, re-check and read all without extra PIN prompts for unlocked keys', async () => {
    await focus('#nav-keys'); await press('Enter');
    await until('mainView === "keys"', 'all keys view');
    assert(await js('document.querySelectorAll("#keys-content .keys-table tbody tr").length') === 3, 'two plugged in + one from history');
    await js('window.__demoCalls.length = 0');
    await click('#keys-content [data-act=keys-recheck]');
    await until('window.__demoCalls.includes("check_updates") && !keysBusy', 're-checked');
    await js('for (const id of ["demo-yk5", "demo-t2"]) { tokens.get(id).options = { ...tokens.get(id).options, credMgmt: true, clientPin: true }; markUnlocked(id, 300); } window.__demoCalls.length = 0;');
    await click('#keys-content [data-act=keys-readall]');
    await until('!keysBusy && window.__demoCalls.filter(c => c === "read_contents").length === 2', 'both read');
    assert(await js('!window.__demoCalls.includes("unlock")'), 'no PIN asked for keys that are unlocked');
  });
  await test('PIN on several keys: each key confirmed, stop at the first error, nothing retried, PIN not kept', async () => {
    await js('window.__demoCalls.length = 0; showKeysView()');
    await click('#kpin [data-act=kpin-start]');
    await focus('#kpin [data-kpin-key="demo-yk5"]'); await press(' ');
    await focus('#kpin [data-kpin-key="demo-t2"]'); await press(' ');
    await focus('#kpin [data-act=kpin-next]'); await press('Enter');
    await until('keysPin.step === "pin"', 'PIN step');
    await focus('#kpin-new'); await type('246810');
    await focus('#kpin-new2'); await type('246811');
    await press('Enter');
    await until('keysPin.error', 'mismatch reported');
    await focus('#kpin-new'); await type('246810');
    await focus('#kpin-new2'); await type('246810');
    await press('Enter');
    await until('keysPin.step === "run" && !!$("kpin-current")', 'first key');
    assert(await js('window.__demoCalls.filter(c => c === "pin_update").length') === 0, 'nothing sent before the explicit click');
    await focus('#kpin-current'); await type('000000');       // wrong current PIN on the first key
    await press('Enter');
    await until('keysPin.step === "done"', 'stopped');
    assert(await js('window.__demoCalls.filter(c => c === "pin_update").length') === 1, 'exactly one attempt, no retry, second key untouched');
    assert(await js('keysPin.results["demo-yk5"] === "error" && !keysPin.results["demo-t2"] && keysPin.newPin === ""'), 'result per key; new PIN cleared');
    assert(await js('/7/.test(keysPin.error)'), 'the error says how many attempts are left');
    await click('#kpin [data-act=kpin-close]');
    await click('#kpin [data-act=kpin-start]');
    await focus('#kpin [data-kpin-key="demo-t2"]'); await press(' ');
    await click('#kpin [data-act=kpin-next]');
    await focus('#kpin-new'); await type('246810'); await focus('#kpin-new2'); await type('246810'); await press('Enter');
    await until('!!$("kpin-current")', 'key step');
    await focus('#kpin-current'); await type('123456'); await press('Enter');
    await until('keysPin.step === "done" && keysPin.results["demo-t2"] === "changed"', 'changed');
    await click('#kpin [data-act=kpin-close]');
  });
  await test('company advisory sources: finding names its source, status listed, nothing to configure', async () => {
    await js(`(() => { const tk = tokens.get("demo-yk5");
      tk.advisories = [{ id: "CVE-2024-45678", severity: "MEDIUM" }, { id: "CORP-1", severity: "HIGH", title: "<b>x</b>", origin: "Contoso <IT>" }];
      selectToken("demo-yk5"); renderSecurity(tk); })()`);
    const origins = await js('[...$("sec-advisories").querySelectorAll(".advisory-origin")].map(e => e.textContent)');
    assert(origins.length === 1 && origins[0].includes('Contoso <IT>'), `only the company finding shows its source: ${origins}`);
    assert(await js('!$("sec-advisories").querySelector("b")'), 'escaped');
    await js('switchTab("security")');
    await js(`dataStatus = { ...(dataStatus || {}), advisories: { source: "bundled", updated: new Date().toISOString(), count: 5,
      policy: [{ name: "Contoso", status: "ok", count: 3 }, { name: "Lab", status: "invalid", count: 0 }] } }; renderDataStatus();`);
    const text = await js('$("data-status").textContent');
    assert(text.includes('Contoso') && text.includes('3') && text.includes('Lab'), text);
    assert(await js('!document.querySelector("input[name*=policy], [data-act*=policy]")'), 'no settings for the sources');
  });
  await test('rejected company policy stays visible with no accepted sources and in all languages', async () => {
    await js(`dataStatus.advisories.policy = []; dataStatus.advisories.policy_config_error = true; renderDataStatus();`);
    assert((await js('$("data-status").textContent')).includes(await js("t('data.policy.configError')")), 'configuration failure visible without sources');
    assert(await js("!!policySourceWarning({offline:false}) && !policySourceWarning({offline:true})"), 'live assessment explains missing policy');
    assert(await js("Object.values(STRINGS).every(s => typeof s['data.policy.configError'] === 'string' && s['data.policy.configError'].includes('KeyMelier'))"), 'all translations include restart guidance');
    await js('dataStatus.advisories.policy_config_error = false; renderDataStatus();');
    assert(await js("!policySourceWarning({offline:false})"), 'correct policy has no configuration warning');
  });
  await test('About names the build commit; the diagnostic report has the same full commit', async () => {
    const full = '4216033e9d042fa2a010ffeb0374756297418b09';
    await js(`appSettings.build = { signed: false, notarized: false, ci: true, commit: '${full}', modified: false }; openAbout();`);
    assert((await js('$("about-build").textContent')).includes('4216033') && !(await js('$("about-build").textContent')).includes(full.slice(7, 14)), 'short commit');
    await click('#about-dialog [data-about=diag]');
    await until('!!$("diag-preview")', 'preview');
    assert(JSON.parse(await js('$("diag-preview").textContent')).app.build.commit === full, 'full commit in the report');
    await js('openAbout(false); appSettings.build = { commit: "' + full + '", modified: true }; openAbout();');
    assert(/modified|verändert/.test(await js('$("about-build").textContent')), 'a locally modified build says so');
    for (const bad of ['null', '"xyz"', '"' + full.toUpperCase() + '"', '"<b>' + full + '</b>"']) {
      await js(`openAbout(false); appSettings.build = { commit: ${bad}, modified: false }; openAbout();`);
      assert(/unknown|unbekannt/.test(await js('$("about-build").textContent')), `invalid commit ${bad} shows unknown`);
    }
    await js('openAbout(false); appSettings.build = { signed: false, notarized: false };');
  });
  await test('licenses: full plain text, literal search, document switching, export and close race', async () => {
    await js('window.__lastSave = null; openAbout();');
    await click('#about-dialog [data-about=licenses]');
    await until('!!$("license-text")', 'license reader');
    assert(await js('$("license-text").value.includes("<script>") && !window.__licenseInjected'), 'notice markup stays inert');
    assert(await js('(() => { const r = document.querySelector(".licenses-dialog").getBoundingClientRect(); return r.top >= 0 && r.bottom <= innerHeight; })()'), 'reader fits');
    await type('MIT'); await press('Enter');
    assert(await js('$("license-text").value.slice($("license-text").selectionStart, $("license-text").selectionEnd) === "MIT"'), 'first match selected');
    await click('#about-dialog [data-about=license-find]');
    assert(await js('$("license-result").textContent.includes("2")'), 'next match selected');
    await click('#about-dialog [data-about=license-save]');
    assert(await js('window.__lastSave.text === $("license-text").value'), 'complete original text exported');
    await js('$("license-document").value = "2"; $("license-document").dispatchEvent(new Event("change"));');
    assert(await js('JSON.parse($("license-text").value).sources.length === 0'), 'source manifest readable');
    await click('#about-dialog [data-about=license-back]');
    await until('!!document.querySelector("[data-about=licenses]")', 'back in About');
    await js('window.__getLicenseOriginal = window.pywebview.api.get_licenses; window.pywebview.api.get_licenses = () => new Promise(r => { window.__resolveLicense = r; }); void openLicenses();');
    await press('Escape');
    await js('window.__resolveLicense({ bundled: true, documents: [{ id: "notices", text: "late" }] }); window.pywebview.api.get_licenses = window.__getLicenseOriginal;');
    assert(await js('$("about-dialog").classList.contains("hidden") && !$("license-text")'), 'late response never reopens closed dialog');
  });
  await test('diagnostic report: preview first, Back saves nothing, Save writes exactly the preview (privately)', async () => {
    await js('window.__lastSave = null; window.__demoCalls.length = 0; openAbout();');
    await until('!!document.querySelector("#about-dialog [data-about=diag]")', 'about dialog');
    await focus('#about-dialog [data-about=diag]'); await press('Enter');
    await until('!!$("diag-preview")', 'preview');
    const preview = await js('$("diag-preview").textContent');
    const report = JSON.parse(preview);
    assert(report.format === 'keymelier-diagnostics' && Array.isArray(report.recent_errors), preview.slice(0, 120));
    assert(await js('(() => { const r = document.querySelector(".diag-dialog").getBoundingClientRect(); return r.top >= 0 && r.bottom <= innerHeight && r.left >= 0 && r.right <= innerWidth; })()'), 'dialog fits the window');
    await click('#about-dialog [data-about=diag-cancel]');
    await until('!!document.querySelector("#about-dialog [data-about=diag]")', 'back in About');
    assert(await js('window.__lastSave === null'), 'Back writes nothing');
    await click('#about-dialog [data-about=diag]');
    await until('!!$("diag-preview")', 'preview again');
    const shown = await js('$("diag-preview").textContent');
    await click('#about-dialog [data-about=diag-save]');
    await until('window.__lastSave !== null', 'saved');
    assert(await js('window.__lastSave.text') === shown, 'saved text equals the preview');
    assert(await js('window.__lastSave.priv === true && /^keymelier-diagnostics-\\d{4}-\\d{2}-\\d{2}\\.json$/.test(window.__lastSave.name)'), 'private file, dated name');
    assert(await js('$("about-dialog").classList.contains("hidden")'), 'closes after saving');
    await js('tokens.clear(); render();');
    await js('openAbout(); openDiagnostics();');
    await until('!!$("diag-preview")', 'works without a key');
    await press('Escape');
    await js('location.hash = ""');
  });
  await test('read feedback, dialog completion, batch cancellation and algorithm results', async () => {
    await callPage(send, require('./read_results.cjs'));
  });
  await test('no uncaught errors or console errors on the page', async () => {
    assert(!pageErrors.length, pageErrors.join('\n'));
  });

  const failed = results.filter(r => !r.ok);
  for (const r of results) console.log(`${r.ok ? 'ok  ' : 'FAIL'} ${r.name}${r.ok ? '' : `\n     ${r.error}`}`);
  console.log(`${results.length - failed.length}/${results.length} UI tests passed`);
  if (failed.length) {
    log.unshift(...failed.map(r => `[failed] ${r.name}: ${r.error}`));
    await saveArtifacts(send, log, 'failure');
  }
  await browser.close();
  return failed.length ? 1 : 0;
}

async function saveArtifacts(send, log, label) {
  fs.mkdirSync(ARTIFACTS, { recursive: true });
  try {
    const shot = await send('Page.captureScreenshot', { format: 'png' });
    fs.writeFileSync(path.join(ARTIFACTS, `${label}.png`), Buffer.from(shot.data, 'base64'));
  } catch (e) { log.push(`[screenshot failed] ${e.message}`); }
  fs.writeFileSync(path.join(ARTIFACTS, 'browser.log'), log.join('\n') || '(no browser console output)');
  console.log(`artifacts: ${ARTIFACTS}`);
}

// a timeout or crash never leaves the browser running (killAll)
const timer = setTimeout(() => { console.error(`UI tests timed out after ${TIMEOUT_MS / 1000}s`); killAll(); process.exit(1); }, TIMEOUT_MS);
main().then(code => { clearTimeout(timer); process.exit(code); }, e => { clearTimeout(timer); console.error(e); killAll(); process.exit(1); });
