// Run in the page after the last test that uses the demo inventory.
module.exports = async function readResultChecks() {
  const check = (ok, msg) => { if (!ok) throw Error(msg); };
  const p = {id:'read-first', history_id:'saved', options:{clientPin:true}};
  const q = {id:'read-second', options:{clientPin:true,credMgmt:true}};
  const original = call;
  const seen = [];
  let bulk, probe, testCalls = 0, rejectTest = false;
  const status = () => $('toast-container').lastElementChild;
  const hasText = text => status().textContent.includes(text);
  const isStopped = n => hasText(t('keys.readStopped', {n}));
  const turn = () => new Promise(resolve => setTimeout(resolve, 0));
  const deferred = () => {
    let finish;
    const promise = new Promise(r => { finish = r; });
    return {promise, finish};
  };
  call = async (method, args) => {
    if (method === 'read_contents') {
      seen.push(args.token_id);
      if (bulk instanceof Error) throw bulk;
      return bulk;
    }
    if (method === 'passkeys_probe') return probe;
    if (method === 'passkeys_probe_cancel') return {};
    if (method === 'unlock') return {ttl:300};
    if (method === 'history_list') return {keys:[]};
    if (method === 'function_test_info') return {algorithms:[-48,-49,-50], needs_pin:true};
    if (method === 'function_test') {
      testCalls++;
      if (rejectTest) throw new Error('retry failed');
      return {ok:true, seconds:1, algorithm:args.algorithm, steps:[]};
    }
    return original(method,args);
  };
  try {
    tokens.clear();
    tokens.set(p.id,p);
    tokens.set(q.id,q);
    selectedId = p.id;
    switchTab('overview');
    markUnlocked(q.id,300,'read');
    for (const [data, outcome, message] of [
      [{sites:0}, 'success', t('ql.got.sites',{n:0})],
      [{sites:0, failed:['reader']}, 'partial', t('read.reader')],
      [{sites:0, failed:['oath'],locked:['oath']}, 'partial', t('read.locked',{part:t('tile.oath')})],
      [{failed:['passkeys']}, 'failed', t('read.incomplete',{part:t('tile.passkeys')})],
      [{sites:1,removed:true}, 'removed', t('read.disconnected')],
      [{}, 'skipped', t('read.empty')],
      [new Error('test error'), 'failed', 'test error'],
    ]) {
      bulk = data;
      check(await readContentsNow(p) === outcome && hasText(message), 'read outcome ' + message);
      check(status().classList.contains('success') === (outcome === 'success'), 'toast for ' + outcome);
    }
    seen.length = 0;
    historyKeys.set(p.history_id,{probe:{complete:true}});
    let batch = readAllKeys();
    check(quickUnlock?.mode === 'probe', 'first dialog is a search');
    closeQuickUnlock();
    await batch;
    check(!seen.length && isStopped(0), 'old history cannot advance the cancelled batch');

    const search = deferred();
    probe = search.promise;
    batch = readAllKeys();
    const submitted = probeSubmit();
    $('quick-unlock').querySelector('[data-ql=stop]').click();
    search.finish({complete:true, found:[]}); // Stop wins even if the reply was already on its way.
    await Promise.all([submitted, batch]);
    check(!seen.length && isStopped(0), 'stop prevents both the supplementary read and the next key');

    probe = {complete:false, found:[], counts:{error:1}};
    bulk = {oath:2};
    const incomplete = readKey(p);
    await probeSubmit();
    check(await incomplete === 'partial' && seen.join() === p.id && hasText(t('ql.got.oath', {n:2}))
      && status().classList.contains('error'), 'failed FIDO search still reports a successful independent OATH read');

    probe = {complete:true, found:[]};
    for (const [data,message] of [[{failed:['reader']},t('read.reader')],[new Error('read failed'), 'read failed']]) {
      bulk = data;
      const reading = readKey(p);
      await probeSubmit();
      check(await reading === 'partial' && hasText(message) && status().classList.contains('error'), 'after search ' + message);
    }
    seen.length = 0;
    bulk = {sites:0};
    batch = readAllKeys();
    await probeSubmit();
    await batch;
    check(seen.join() === [p.id,q.id].join(), 'fresh search advances without stored history');

    seen.length = 0;
    const pending = deferred();
    bulk = pending.promise;
    p.options.credMgmt = true;
    unlockedUntil.delete(q.id);
    batch = readAllKeys();
    $('quick-unlock').querySelector('.ql-pin').value = 'demo';
    const unlock = quickUnlockSubmit();
    await turn();
    check(!quickUnlock && seen.join() === p.id && keysBusy === 'read', 'batch waits after unlock until contents arrive');
    pending.finish({sites:1,failed:['reader']});
    await unlock;
    await turn();
    check(quickUnlock?.id === q.id, 'second dialog after partial read');
    closeQuickUnlock();
    await batch;
    check(isStopped(0), 'partial read does not count');

    bulk = {sites:0};
    batch = readAllKeys();
    await turn();
    check(quickUnlock?.id === q.id, 'second dialog after success');
    onTokenDisconnected({id:q.id});
    await batch;
    check(isStopped(1) && !quickUnlock, 'disconnect settles dialog and counts first successful read');

    await loadFunctionTest(p);
    const card = $('ft-card');
    await runFunctionTest('synthetic');
    check(card.querySelector('.pass')?.textContent.includes('ML-DSA-44'), '44 passed');
    const menu = card.querySelector('select');
    const pin = card.querySelector('.ft-pin');
    pin.value = 'demo';
    menu.focus();
    function select(v) {
      const current = card.querySelector('select');
      current.value = v;
      current.dispatchEvent(new Event('change',{bubbles:true}));
    }
    select('-49');
    check(!card.querySelector('.pass') && card.querySelector('[role=status]').textContent.includes('ML-DSA-65')
      && card.textContent.includes(t('ft.untested')) && card.querySelector('button').textContent === t('ft.start'),
      'new selection shows its untested status');
    check(card.querySelector('.ft-pin') === pin && pin.value === 'demo', 'input preserved during selection');
    select('-48');
    check(card.querySelector('.pass')?.textContent.includes('ML-DSA-44') && testCalls === 1, '44 keeps its own result');
    select('-49');
    await runFunctionTest('synthetic');
    check(card.querySelector('.pass')?.textContent.includes('ML-DSA-65'), '65 passed');
    select('-48');
    rejectTest = true;
    await runFunctionTest('synthetic');
    const checkFailed = () => check(!card.querySelector('.pass') &&
      card.querySelector('.fail')?.textContent.includes('ML-DSA-44 · retry failed'), 'retry replaces previous success');
    checkFailed();
    await loadFunctionTest(p);
    checkFailed();
    select('-49');
    check(card.querySelector('.pass')?.textContent.includes('ML-DSA-65') && testCalls === 3, 'other result survives retry and reload');
    onTokenDisconnected({id:p.id});
    check(!functionTests.has(p.id), 'test results expire on unplug');
  } finally {
    call = original;
  }
};
