const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const { isPublicAddress, resolvePublicAddress, createAgents } = require('../src/core/target-guard');
const { scanPorts } = require('../src/core/port-scanner');

const blocked = { code: 'EBLOCKEDTARGET' };

function get(url, agent) {
  return new Promise((resolve, reject) => {
    http.get(url, { agent }, res => {
      res.resume();
      res.on('end', () => resolve(res.statusCode));
    }).on('error', reject);
  });
}

async function withServer(run) {
  let hits = 0;
  const server = http.createServer((req, res) => { hits++; res.end('ok'); });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    await run(server.address().port, () => hits);
  } finally {
    server.close();
  }
}

test('private and reserved addresses are not public', () => {
  for (const ip of [
    '0.0.0.0', '10.1.2.3', '100.64.0.1', '127.0.0.1', '169.254.169.254',
    '172.16.0.1', '172.31.255.255', '192.168.1.1', '224.0.0.1', '255.255.255.255',
    '::', '::1', '::ffff:127.0.0.1', '::ffff:7f00:1', 'fc00::1', 'fe80::1', 'ff02::1',
    '64:ff9b::7f00:1', '2002:7f00:1::', '2001:db8::1', 'not-an-ip'
  ]) {
    assert.strictEqual(isPublicAddress(ip), false, ip);
  }
});

test('public addresses are public', () => {
  for (const ip of ['1.1.1.1', '8.8.8.8', '172.32.0.1', '2606:4700:4700::1111']) {
    assert.strictEqual(isPublicAddress(ip), true, ip);
  }
});

test('hosts that resolve to a private address are rejected', async () => {
  await assert.rejects(resolvePublicAddress('localhost'), blocked);
  await assert.rejects(resolvePublicAddress('[::1]'), blocked);
  assert.strictEqual(await resolvePublicAddress('1.1.1.1'), '1.1.1.1');
});

test('guarded requests never reach a private server', async () => {
  await withServer(async (port, hits) => {
    const { httpAgent } = createAgents(false);
    for (const host of ['127.0.0.1', 'localhost', '2130706433', '0x7f.1']) {
      await assert.rejects(get(`http://${host}:${port}/`, httpAgent), blocked, host);
    }
    assert.strictEqual(hits(), 0);
    assert.strictEqual(await get(`http://127.0.0.1:${port}/`, createAgents(true).httpAgent), 200);
    assert.strictEqual(hits(), 1);
  });
});

test('port scan honours allowPrivate', async () => {
  await withServer(async port => {
    await assert.rejects(scanPorts('localhost', { ports: [port], allowPrivate: false }), blocked);
    const result = await scanPorts('127.0.0.1', { ports: [port] });
    assert.strictEqual(result.openPorts[0].port, port);
  });
});
