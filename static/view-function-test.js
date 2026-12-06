'use strict';

// Keep the selection and the active request tied to one device connection.
const functionTests = new Map();
const ftSteps = { register: 'ft.step.register', sign_in: 'ft.step.signIn', signature: 'ft.step.signature' };

function ftCheck(ok, name, mark = ok ? '✓' : '✕') {
  return uiElement('div', {class: `att-check ${ok ? 'pass' : 'fail'}`},
    uiElement('span', {class: 'att-check-icon'}, mark), uiElement('div', {class: 'att-check-name'}, name));
}

function displayAlgorithmResult(box, button, state) {
  box.replaceChildren();
  const result = state.results.get(state.algorithm);
  button.textContent = t(result ? 'ft.again' : 'ft.start');
  if (result) {
    const message = result.ok ? t('ft.ok', {s: result.seconds})
      : result.error ? errorMessage({data: result, message: result.error}) : t('ft.failed');
    const checks = uiElement('div', {class: 'att-checks'},
      (result.steps || []).map(item => ftCheck(item.ok, t(ftSteps[item.step]))));
    if (result.ok) checks.append(ftCheck(true, t(result.user_verified ? 'ft.uv' : 'ft.noUv'), result.user_verified ? '✓' : '○'));
    box.append(uiElement('div', {class: `att-summary ${result.ok ? 'pass' : 'fail'}`, role: 'status'},
      coseName(result.algorithm), ' · ', message), checks);
  } else {
    box.append(uiElement('p', {class: 'card-text', role: 'status'}, coseName(state.algorithm), ' · ', t('ft.untested')));
  }
}

function renderFunctionTest() {
  const card = $('ft-card');
  const state = functionTests.get(selectedId);
  if (!card) return;
  card.replaceChildren();
  card.classList.toggle('hidden', !state || !tokens.has(selectedId));
  if (!state || !tokens.has(selectedId)) return;
  card.append(uiElement('h2', {}, t('ft.title')), uiElement('p', {class: 'card-text'}, t('ft.text')));
  if (state.running) {
    card.append(uiElement('div', {class: 'uv-wait', role: 'status'},
      uiElement('span', {class: 'uv-icon'}, iconNode('key', 26)),
      uiElement('span', {}, coseName(state.algorithm), ' · ', t(ftSteps[state.step]), ' · ', t('ft.touch'))));
    return;
  }
  if (state.loading) {
    card.append(uiElement('p', {role: 'status'}, t('mg.loading')));
    return;
  }
  if (state.infoError) {
    const retry = uiElement('button', {type: 'button', class: 'btn btn-secondary'}, t('pin.retry'));
    retry.addEventListener('click', () => {
      const token = tokens.get(selectedId);
      if (token && state === functionTests.get(token.id)) loadFunctionTest(token);
    });
    card.append(uiElement('p', {role: 'status'}, errorMessage(state.infoError) || t('ft.unavailable')), retry);
    return;
  }
  if (!state.algorithms.length) {
    card.append(uiElement('p', {}, t('ft.unavailable')));
    return;
  }

  const box = uiElement('div', {class: 'ft-result'});
  const button = uiElement('button', {type: 'submit', class: 'btn btn-secondary'});
  const form = uiElement('form', {class: 'ft-form', autocomplete: 'off'});
  if (state.algorithms.length > 1) {
    const field = selectFieldNode('ft-algorithm', t('ft.algorithm'),
      state.algorithms.map(alg => [alg, coseName(alg), alg === state.algorithm]));
    field.addEventListener('change', event => {
      if (!field.isConnected || state.running) return;
      state.algorithm = Number(event.target.value);
      displayAlgorithmResult(box, button, state);
    });
    form.append(field);
  } else {
    form.append(uiElement('p', {}, t('ft.algorithm'), ' · ', coseName(state.algorithm)));
  }
  displayAlgorithmResult(box, button, state);
  form.append(box);
  if (state.needsPin) form.append(fieldNode('ft-pin', t('pin.form.current')));
  form.append(uiElement('div', {class: 'form-actions att-actions'}, button));
  card.append(form);
}

async function loadFunctionTest(token) {
  const previous = functionTests.get(token.id);
  if (previous?.running) { renderFunctionTest(); return; }
  const state = {loading: true, algorithms: [], needsPin: false,
    results: previous?.results ?? new Map(), algorithm: previous?.algorithm ?? -7};
  functionTests.set(token.id, state);
  renderFunctionTest();
  try {
    const info = await call('function_test_info', {token_id: token.id});
    state.algorithms = info.algorithms ?? [-7];
    state.needsPin = !!info.needs_pin;
    if (!state.algorithms.includes(state.algorithm)) state.algorithm = state.algorithms[0];
  } catch (e) {
    state.infoError = e || new Error(t('ft.unavailable'));
    state.waiting = e?.data?.code === 'busy'; // Refresh after an attestation releases the device.
  }
  state.loading = false;
  if (functionTests.get(token.id) === state && selectedId === token.id) renderFunctionTest();
}

function functionTestTouch({id, step}) {
  const state = functionTests.get(id);
  if (!state?.running || !Object.hasOwn(ftSteps, step) || state.step === step) return;
  state.step = step;
  if (selectedId === id) renderFunctionTest();
}

async function runFunctionTest(pin) {
  const id = selectedId;
  const state = functionTests.get(id);
  if (!tokens.has(id) || !state || state.loading || state.running || state.infoError || !state.algorithms.includes(state.algorithm)) return;
  clearSecretInputs($('ft-card'));
  state.running = true;
  state.step = 'register';
  const algorithm = state.algorithm;
  renderFunctionTest();
  try {
    const result = await call('function_test', {token_id: id, pin: pin || null, algorithm});
    state.results.set(algorithm, result.algorithm != null && result.algorithm !== algorithm
      ? {algorithm, ok: false} : {...result, algorithm});
    if (result.code === 'pin_required') state.needsPin = true;
  } catch (e) {
    state.results.set(algorithm, {ok: false, algorithm, error: e.message, code: e.data?.code, steps: []});
  }
  state.running = false;
  if (functionTests.get(id) === state && selectedId === id) renderFunctionTest();
}
