const test = require('node:test');
const assert = require('node:assert');
const {
  MAX_PORTS, parseHost, parseUrl, parsePortOptions, isLocalHostHeader
} = require('../src/web/validation');

const invalid = { name: 'ValidationError', status: 400 };

test('parseHost accepts hostnames and rejects anything else', () => {
  assert.strictEqual(parseHost('example.com'), 'example.com');
  for (const host of [undefined, '', '-a', 'a b', 'a/b', ['example.com'], {}]) {
    assert.throws(() => parseHost(host), invalid);
  }
});

test('parseUrl adds https and rejects invalid input', () => {
  assert.strictEqual(parseUrl('example.com'), 'https://example.com/');
  assert.strictEqual(parseUrl('http://example.com/a'), 'http://example.com/a');
  for (const url of [undefined, '', 'https://', 5, {}]) {
    assert.throws(() => parseUrl(url), invalid);
  }
});

test('parsePortOptions validates and limits ports', () => {
  assert.deepStrictEqual(parsePortOptions({ ports: '80,443,80' }).ports, [80, 443]);
  assert.throws(() => parsePortOptions({ ports: '80,abc' }), invalid);
  assert.throws(() => parsePortOptions({ ports: [70000] }), invalid);
  assert.throws(() => parsePortOptions({ ports: Array(MAX_PORTS + 1).fill(80) }), invalid);
  assert.throws(() => parsePortOptions({ startPort: 100, endPort: 1 }), invalid);
  const range = parsePortOptions({ startPort: 1, endPort: 65535 });
  assert.strictEqual(range.endPort - range.startPort + 1, MAX_PORTS);
});

test('parsePortOptions keeps the timeout in range', () => {
  assert.strictEqual(parsePortOptions({}).timeout, 2000);
  assert.strictEqual(parsePortOptions({ timeout: 'abc' }).timeout, 2000);
  assert.strictEqual(parsePortOptions({ timeout: 999999 }).timeout, 10000);
});

test('only local Host headers are accepted', () => {
  for (const host of ['localhost:3000', '127.0.0.1:3000', '[::1]:3000', 'localhost']) {
    assert.strictEqual(isLocalHostHeader(host), true, host);
  }
  for (const host of ['evil.example:3000', 'localhost.evil.example', '', undefined]) {
    assert.strictEqual(isLocalHostHeader(host), false, String(host));
  }
});
