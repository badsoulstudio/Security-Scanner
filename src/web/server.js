const express = require('express');
const path = require('path');

const { scanPorts, quickScan, COMMON_PORTS } = require('../core/port-scanner');
const { checkUrl, checkSecurityHeaders, checkSSL, checkSensitivePaths } = require('../core/url-checker');
const { checkPassword, checkPasswordSync, generateStrongPassword, generatePassphrase, COMMON_PASSWORDS_COUNT } = require('../core/password-checker');

const { parseHost, parseUrl, parsePortOptions, isLoopbackHost, isLocalHostHeader } = require('./validation');

const app = express();
const PORT = process.env.PORT || 3000;
// Local only by default. The API has no authentication.
const HOST = process.env.HOST || '127.0.0.1';
// Private and reserved addresses are blocked unless explicitly allowed
const allowPrivate = process.env.ALLOW_PRIVATE_TARGETS === 'true';

function sendError(res, label, error) {
  if (error.status === 400) return res.status(400).json({ error: error.message });
  if (error.code === 'EBLOCKEDTARGET') return res.status(403).json({ error: error.message });
  console.error(`${label} error:`, error);
  return res.status(500).json({ error: error.message });
}

// Middleware
if (isLoopbackHost(HOST)) {
  app.use((req, res, next) => {
    if (isLocalHostHeader(req.headers.host)) return next();
    return res.status(403).json({ error: 'Host header not allowed' });
  });
}
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ═══════════════════════════════════════════════════════════════
// API ROUTES
// ═══════════════════════════════════════════════════════════════

// Health check
app.get('/api/health', (req, res) => {
  res.json({ 
    status: 'ok', 
    timestamp: new Date().toISOString(),
    version: '1.0.0'
  });
});

// ───────────────────────────────────────────────────────────────
// PORT SCANNER
// ───────────────────────────────────────────────────────────────

/**
 * POST /api/port-scan
 * Body: { host, ports?, startPort?, endPort?, timeout?, quick? }
 */
app.post('/api/port-scan', async (req, res) => {
  try {
    const host = parseHost(req.body.host);
    const options = {
      ...parsePortOptions(req.body),
      concurrency: 50, // Lower for web
      allowPrivate
    };

    let results;
    if (req.body.quick) {
      results = await quickScan(host, options);
    } else {
      results = await scanPorts(host, options);
    }

    res.json(results);
  } catch (error) {
    sendError(res, 'Port scan', error);
  }
});

// Common ports list
app.get('/api/port-scan/common-ports', (req, res) => {
  res.json(COMMON_PORTS);
});

// ───────────────────────────────────────────────────────────────
// URL CHECKER
// ───────────────────────────────────────────────────────────────

/**
 * POST /api/url-check
 * Body: { url, checkHeaders?, checkSsl?, checkRedirects?, checkPaths? }
 */
app.post('/api/url-check', async (req, res) => {
  try {
    const { checkHeaders = true, checkSsl = true, checkRedirects = true, checkPaths = false } = req.body;
    const url = parseUrl(req.body.url);

    const results = await checkUrl(url, {
      checkHeaders,
      checkSsl,
      checkRedirectChain: checkRedirects,
      checkPaths,
      allowPrivate
    });

    res.json(results);
  } catch (error) {
    sendError(res, 'URL check', error);
  }
});

// Headers check only
app.post('/api/url-check/headers', async (req, res) => {
  try {
    const url = parseUrl(req.body.url);
    const results = await checkSecurityHeaders(url, { allowPrivate });
    res.json(results);
  } catch (error) {
    sendError(res, 'Header check', error);
  }
});

// SSL check only
app.post('/api/url-check/ssl', async (req, res) => {
  try {
    const url = parseUrl(req.body.url);
    const results = await checkSSL(url, { allowPrivate });
    res.json(results);
  } catch (error) {
    sendError(res, 'SSL check', error);
  }
});

// ───────────────────────────────────────────────────────────────
// PASSWORD CHECKER
// ───────────────────────────────────────────────────────────────

/**
 * POST /api/password-check
 * Body: { password, checkHIBP? }
 */
app.post('/api/password-check', async (req, res) => {
  try {
    const { password, checkHIBP = true } = req.body;

    if (!password) {
      return res.status(400).json({ error: 'Password parameter is required' });
    }

    if (password.length > 128) {
      return res.status(400).json({ error: 'Password too long (max 128 characters)' });
    }

    const results = await checkPassword(password, { checkHIBPApi: checkHIBP });
    res.json({
      ...results,
      meta: {
        commonPasswordsChecked: COMMON_PASSWORDS_COUNT,
        hibpChecked: checkHIBP
      }
    });
  } catch (error) {
    console.error('Password check error:', error);
    res.status(500).json({ error: error.message });
  }
});

/**
 * GET /api/password-check/generate
 * Query: length (optional, default 16), type (optional: 'random' or 'passphrase')
 */
app.get('/api/password-check/generate', (req, res) => {
  try {
    const type = req.query.type || 'random';
    
    if (type === 'passphrase') {
      const wordCount = Math.min(Math.max(parseInt(req.query.words) || 4, 3), 8);
      const result = generatePassphrase(wordCount);
      res.json(result);
    } else {
      const length = Math.min(Math.max(parseInt(req.query.length) || 16, 8), 64);
      const result = generateStrongPassword(length);
      res.json(result);
    }
  } catch (error) {
    console.error('Password generate error:', error);
    res.status(500).json({ error: error.message });
  }
});

/**
 * GET /api/password-check/stats
 * Returns password checker statistics
 */
app.get('/api/password-check/stats', (req, res) => {
  res.json({
    commonPasswordsCount: COMMON_PASSWORDS_COUNT,
    features: [
      `Local common password check (${COMMON_PASSWORDS_COUNT} passwords)`,
      'Have I Been Pwned API integration',
      'Advanced pattern detection',
      'Entropy calculation',
      'Crack time estimation',
      'Strength scoring (0-4)',
      'Improvement recommendations'
    ]
  });
});

// ═══════════════════════════════════════════════════════════════
// ERROR HANDLING
// ═══════════════════════════════════════════════════════════════

// 404 handler
app.use('/api/*', (req, res) => {
  res.status(404).json({ error: 'Endpoint not found' });
});

// All other requests serve index.html
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

// Global error handler
app.use((err, req, res, next) => {
  console.error('Server error:', err);
  res.status(500).json({ error: 'Server error' });
});

// ═══════════════════════════════════════════════════════════════
// START SERVER
// ═══════════════════════════════════════════════════════════════

app.listen(PORT, HOST, () => {
  if (!isLoopbackHost(HOST)) {
    console.warn(`WARNING: listening on ${HOST} without authentication. Put it behind an authenticating proxy.`);
  }
  console.log(`
╔═══════════════════════════════════════════════════════════╗
║  🔒 Security Scanner API                                  ║
║  http://localhost:${PORT}                                    ║
╚═══════════════════════════════════════════════════════════╝

API Endpoints:
  POST /api/port-scan          - Port scanning
  GET  /api/port-scan/common-ports - Common ports list
  
  POST /api/url-check          - Full URL security check
  POST /api/url-check/headers  - Headers check only
  POST /api/url-check/ssl      - SSL check only
  
  POST /api/password-check     - Password security analysis
  GET  /api/password-check/generate - Generate strong password
  GET  /api/password-check/stats - Password checker stats
`);
});

module.exports = app;
