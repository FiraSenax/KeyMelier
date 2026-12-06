'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {waitForPage} = require('./cdp.cjs');

const noDelay = async () => {};
const page = {type: 'page', webSocketDebuggerUrl: 'test-page'};
const err = code => Object.assign(new Error(code), {code});

test('waits for a complete valid port and a ready browser page', async () => {
  const contents = [null, '', '4', '42', '0\n', '65536\n', 'xyz\n', '42001\r\n', '42001\n', '42001\n'];
  let calls = 0;
  const result = await waitForPage(() => {
    const text = contents.shift();
    if (text === null) throw err('ENOENT');
    return text;
  }, () => contents.length > 0, async (port, path) => {
    assert.equal(port, 42001);
    assert.equal(path, '/json/list');
    if (++calls === 1) throw err('ECONNREFUSED');
    if (calls === 2) return [{type: 'page'}];
    return [{type: 'worker'}, page];
  }, noDelay);
  assert.equal(result, page);
  assert.equal(calls, 3);
});

test('browser exit stops polling', async () => {
  let alive = true;
  await assert.rejects(waitForPage(() => '', () => alive, assert.fail, async () => { alive = false; }), /ready page/);
});

test('reports a permanent read error immediately', async () => {
  await assert.rejects(waitForPage(() => { throw err('EACCES'); }, () => true, assert.fail, assert.fail), /EACCES/);
});

test('a timed-out target list request can recover within the startup deadline', async () => {
  let attempts = 0;
  const result = await waitForPage(() => '42001\n', () => attempts < 2, async () => {
    if (++attempts === 1) throw err('ABORT_ERR');
    return [page];
  }, noDelay);
  assert.equal(result, page);
  assert.equal(attempts, 2);
});
