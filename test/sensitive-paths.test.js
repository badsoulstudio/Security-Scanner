const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const { checkUrl } = require('../src/core/url-checker');

async function scan(existingPaths) {
  const server = http.createServer((req, res) => {
    res.statusCode = existingPaths.includes(req.url) ? 200 : 404;
    res.end();
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  try {
    return await checkUrl(`http://127.0.0.1:${server.address().port}/`, {
      checkHeaders: false,
      checkSsl: false,
      checkRedirectChain: false,
      checkPaths: true
    });
  } finally {
    server.close();
  }
}

test('security.txt is reported without lowering the score', async () => {
  const result = await scan(['/.well-known/security.txt']);
  assert.strictEqual(result.sensitivePaths.securityTxt, true);
  assert.deepStrictEqual(result.sensitivePaths.found, []);
  assert.deepStrictEqual(result.issues, []);
  assert.strictEqual(result.overallScore, 100);
});

test('a missing security.txt does not lower the score', async () => {
  const result = await scan([]);
  assert.strictEqual(result.sensitivePaths.securityTxt, false);
  assert.strictEqual(result.overallScore, 100);
});

test('an exposed .env file is still an issue', async () => {
  const result = await scan(['/.env', '/.well-known/security.txt']);
  assert.deepStrictEqual(result.sensitivePaths.found.map(f => f.path), ['/.env']);
  assert.strictEqual(result.overallScore, 75);
});
