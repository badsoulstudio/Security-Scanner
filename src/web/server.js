const express = require('express');
const path = require('path');

const { scanPorts, quickScan, COMMON_PORTS } = require('../core/port-scanner');
const { checkUrl, checkSecurityHeaders, checkSSL, checkSensitivePaths } = require('../core/url-checker');
const { checkPassword, checkPasswordSync, generateStrongPassword, generatePassphrase, COMMON_PASSWORDS_COUNT } = require('../core/password-checker');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// CORS
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept');
  next();
});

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
    const { host, ports, startPort, endPort, timeout = 2000, quick = false } = req.body;

    if (!host) {
      return res.status(400).json({ error: 'Host parameter is required' });
    }

    // Hostname validation
    const hostRegex = /^[a-zA-Z0-9][a-zA-Z0-9.-]*[a-zA-Z0-9]$|^[a-zA-Z0-9]$|^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
    if (!hostRegex.test(host)) {
      return res.status(400).json({ error: 'Invalid host format' });
    }

    const options = {
      timeout: Math.min(parseInt(timeout), 10000), // Max 10 seconds
      concurrency: 50 // Lower for web
    };

    if (ports) {
      options.ports = Array.isArray(ports) ? ports : ports.split(',').map(Number);
    }
    if (startPort && endPort) {
      options.startPort = Math.max(1, parseInt(startPort));
      options.endPort = Math.min(65535, parseInt(endPort));
      
      // Max 1000 port limit
      if (options.endPort - options.startPort > 1000) {
        options.endPort = options.startPort + 1000;
      }
    }

    let results;
    if (quick) {
      results = await quickScan(host, options);
    } else {
      results = await scanPorts(host, options);
    }

    res.json(results);
  } catch (error) {
    console.error('Port scan error:', error);
    res.status(500).json({ error: error.message });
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
    let { url, checkHeaders = true, checkSsl = true, checkRedirects = true, checkPaths = false } = req.body;

    if (!url) {
      return res.status(400).json({ error: 'URL parameter is required' });
    }

    // Fix URL
    if (!url.startsWith('http://') && !url.startsWith('https://')) {
      url = 'https://' + url;
    }

    // URL validation
    try {
      new URL(url);
    } catch {
      return res.status(400).json({ error: 'Invalid URL format' });
    }

    const results = await checkUrl(url, {
      checkHeaders,
      checkSsl,
      checkRedirectChain: checkRedirects,
      checkPaths
    });

    res.json(results);
  } catch (error) {
    console.error('URL check error:', error);
    res.status(500).json({ error: error.message });
  }
});

// Headers check only
app.post('/api/url-check/headers', async (req, res) => {
  try {
    let { url } = req.body;

    if (!url) {
      return res.status(400).json({ error: 'URL parameter is required' });
    }

    if (!url.startsWith('http://') && !url.startsWith('https://')) {
      url = 'https://' + url;
    }

    const results = await checkSecurityHeaders(url);
    res.json(results);
  } catch (error) {
    console.error('Header check error:', error);
    res.status(500).json({ error: error.message });
  }
});

// SSL check only
app.post('/api/url-check/ssl', async (req, res) => {
  try {
    let { url } = req.body;

    if (!url) {
      return res.status(400).json({ error: 'URL parameter is required' });
    }

    if (!url.startsWith('http://') && !url.startsWith('https://')) {
      url = 'https://' + url;
    }

    const results = await checkSSL(url);
    res.json(results);
  } catch (error) {
    console.error('SSL check error:', error);
    res.status(500).json({ error: error.message });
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
      'Local common password check (10,000+ passwords)',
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

app.listen(PORT, () => {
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
