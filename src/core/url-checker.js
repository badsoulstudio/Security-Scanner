const axios = require('axios');
const https = require('https');
const { URL } = require('url');
const { createAgents } = require('./target-guard');

// Security headers to check
const SECURITY_HEADERS = {
  'strict-transport-security': {
    name: 'Strict-Transport-Security (HSTS)',
    description: 'Enforces HTTPS connections',
    severity: 'high',
    recommendation: 'max-age=31536000; includeSubDomains; preload'
  },
  'x-frame-options': {
    name: 'X-Frame-Options',
    description: 'Protection against clickjacking attacks',
    severity: 'high',
    recommendation: 'DENY or SAMEORIGIN'
  },
  'x-content-type-options': {
    name: 'X-Content-Type-Options',
    description: 'Protection against MIME sniffing attacks',
    severity: 'medium',
    recommendation: 'nosniff'
  },
  'content-security-policy': {
    name: 'Content-Security-Policy (CSP)',
    description: 'Protection against XSS and injection attacks',
    severity: 'high',
    recommendation: 'Define a strict CSP policy'
  },
  'x-xss-protection': {
    name: 'X-XSS-Protection',
    description: 'Browser XSS filter (legacy)',
    severity: 'low',
    recommendation: '1; mode=block'
  },
  'referrer-policy': {
    name: 'Referrer-Policy',
    description: 'Referrer information control',
    severity: 'medium',
    recommendation: 'strict-origin-when-cross-origin'
  },
  'permissions-policy': {
    name: 'Permissions-Policy',
    description: 'Restrict browser features',
    severity: 'medium',
    recommendation: 'Disable unnecessary features'
  },
  'x-permitted-cross-domain-policies': {
    name: 'X-Permitted-Cross-Domain-Policies',
    description: 'Flash/PDF cross-domain access',
    severity: 'low',
    recommendation: 'none'
  }
};

// Sensitive paths
const SENSITIVE_PATHS = [
  '/.git/config',
  '/.env',
  '/wp-config.php',
  '/config.php',
  '/.htaccess',
  '/phpinfo.php',
  '/server-status',
  '/web.config',
  '/.svn/entries',
  '/backup.sql',
  '/database.sql',
  '/.DS_Store',
  '/admin/',
  '/phpmyadmin/'
];

// Public contact file for security reports (RFC 9116). Good to have, not a leak.
const SECURITY_TXT_PATH = '/.well-known/security.txt';

/**
 * Axios options shared by all requests. A proxy from the environment would
 * connect on our behalf and skip the address check, so it is turned off
 * when private targets are blocked.
 */
function requestOptions(allowPrivate) {
  return {
    ...createAgents(allowPrivate),
    ...(allowPrivate ? {} : { proxy: false })
  };
}

/**
 * Check HTTP Security Headers
 */
async function checkSecurityHeaders(url, { allowPrivate = true } = {}) {
  const results = {
    present: [],
    missing: [],
    score: 0
  };

  try {
    const response = await axios.get(url, {
      timeout: 10000,
      maxRedirects: 5,
      validateStatus: () => true,
      ...requestOptions(allowPrivate)
    });

    const headers = response.headers;
    let presentCount = 0;

    for (const [headerKey, headerInfo] of Object.entries(SECURITY_HEADERS)) {
      const headerValue = headers[headerKey];
      
      if (headerValue) {
        presentCount++;
        results.present.push({
          header: headerInfo.name,
          value: headerValue,
          severity: headerInfo.severity
        });
      } else {
        results.missing.push({
          header: headerInfo.name,
          description: headerInfo.description,
          severity: headerInfo.severity,
          recommendation: headerInfo.recommendation
        });
      }
    }

    results.score = Math.round((presentCount / Object.keys(SECURITY_HEADERS).length) * 100);
  } catch (error) {
    throw new Error(`Header check failed: ${error.message}`);
  }

  return results;
}

/**
 * SSL/TLS certificate check
 */
async function checkSSL(url, { allowPrivate = true } = {}) {
  const parsedUrl = new URL(url);
  
  if (parsedUrl.protocol !== 'https:') {
    return {
      valid: false,
      error: 'URL is not using HTTPS',
      certificate: null
    };
  }

  return new Promise((resolve) => {
    const options = {
      host: parsedUrl.hostname,
      port: parsedUrl.port || 443,
      method: 'GET',
      agent: createAgents(allowPrivate).httpsAgent,
      rejectUnauthorized: false
    };

    const req = https.request(options, (res) => {
      const cert = res.socket.getPeerCertificate();
      
      if (!cert || Object.keys(cert).length === 0) {
        resolve({
          valid: false,
          error: 'Could not retrieve certificate',
          certificate: null
        });
        return;
      }

      const now = new Date();
      const validFrom = new Date(cert.valid_from);
      const validTo = new Date(cert.valid_to);
      const daysUntilExpiry = Math.floor((validTo - now) / (1000 * 60 * 60 * 24));

      resolve({
        valid: res.socket.authorized,
        error: res.socket.authorized ? null : res.socket.authorizationError,
        certificate: {
          subject: cert.subject?.CN || 'N/A',
          issuer: cert.issuer?.O || 'N/A',
          validFrom: validFrom.toISOString(),
          validTo: validTo.toISOString(),
          daysUntilExpiry,
          expired: validTo < now,
          selfSigned: cert.issuer?.CN === cert.subject?.CN,
          fingerprint: cert.fingerprint
        }
      });
    });

    req.on('error', (err) => {
      resolve({
        valid: false,
        error: err.message,
        certificate: null
      });
    });

    req.setTimeout(10000, () => {
      req.destroy();
      resolve({
        valid: false,
        error: 'Connection timeout',
        certificate: null
      });
    });

    req.end();
  });
}

/**
 * Redirect chain analysis
 */
async function checkRedirects(url, { allowPrivate = true } = {}) {
  const chain = [];
  let currentUrl = url;
  let redirectCount = 0;
  const maxRedirects = 10;

  while (redirectCount < maxRedirects) {
    try {
      const response = await axios.get(currentUrl, {
        timeout: 10000,
        maxRedirects: 0,
        validateStatus: (status) => status >= 200 && status < 400,
        ...requestOptions(allowPrivate)
      });

      chain.push({
        url: currentUrl,
        statusCode: response.status,
        statusText: response.statusText
      });

      // Exit if no redirect
      if (response.status < 300 || response.status >= 400) {
        break;
      }

      const location = response.headers.location;
      if (!location) break;

      // Convert relative URL to absolute
      currentUrl = new URL(location, currentUrl).href;
      redirectCount++;

    } catch (error) {
      if (error.response) {
        chain.push({
          url: currentUrl,
          statusCode: error.response.status,
          statusText: error.response.statusText
        });

        const location = error.response.headers.location;
        if (location && error.response.status >= 300 && error.response.status < 400) {
          currentUrl = new URL(location, currentUrl).href;
          redirectCount++;
          continue;
        }
      }
      break;
    }
  }

  // Security analysis
  const issues = [];
  
  // HTTP -> HTTPS downgrade check
  for (let i = 1; i < chain.length; i++) {
    if (chain[i-1].url.startsWith('https://') && chain[i].url.startsWith('http://')) {
      issues.push({
        type: 'downgrade',
        severity: 'high',
        message: 'HTTPS to HTTP downgrade detected'
      });
    }
  }

  // Too many redirects
  if (chain.length > 5) {
    issues.push({
      type: 'excessive_redirects',
      severity: 'low',
      message: `Too many redirects (${chain.length})`
    });
  }

  return {
    chain,
    totalRedirects: chain.length - 1,
    finalUrl: chain[chain.length - 1]?.url || url,
    issues
  };
}

/**
 * Sensitive path/file check
 */
async function checkSensitivePaths(baseUrl, { allowPrivate = true } = {}) {
  const results = {
    found: [],
    checked: 0,
    securityTxt: false
  };

  const parsedUrl = new URL(baseUrl);
  const baseOrigin = parsedUrl.origin;

  const checks = [...SENSITIVE_PATHS, SECURITY_TXT_PATH].map(async (path) => {
    const fullUrl = baseOrigin + path;
    try {
      const response = await axios.get(fullUrl, {
        timeout: 5000,
        maxRedirects: 0,
        validateStatus: () => true,
        ...requestOptions(allowPrivate)
      });

      results.checked++;

      if (response.status === 200 && path === SECURITY_TXT_PATH) {
        results.securityTxt = true;
      } else if (response.status === 200) {
        results.found.push({
          path,
          url: fullUrl,
          statusCode: response.status,
          contentLength: response.headers['content-length'] || 'unknown'
        });
      }
    } catch (error) {
      results.checked++;
    }
  });

  await Promise.all(checks);

  return results;
}

/**
 * Full URL security check
 */
async function checkUrl(url, options = {}) {
  const {
    checkHeaders = true,
    checkSsl = true,
    checkRedirectChain = true,
    checkPaths = false,
    allowPrivate = true,
    onProgress = null
  } = options;

  const results = {
    url,
    timestamp: new Date().toISOString(),
    headers: null,
    ssl: null,
    redirects: null,
    sensitivePaths: null,
    overallScore: 0,
    issues: []
  };

  let totalChecks = 0;
  let completedChecks = 0;

  if (checkHeaders) totalChecks++;
  if (checkSsl) totalChecks++;
  if (checkRedirectChain) totalChecks++;
  if (checkPaths) totalChecks++;

  try {
    // Security Headers
    if (checkHeaders) {
      results.headers = await checkSecurityHeaders(url, { allowPrivate });
      completedChecks++;
      if (onProgress) onProgress(completedChecks, totalChecks, 'Headers check completed');
      
      if (results.headers.score < 50) {
        results.issues.push({
          type: 'weak_headers',
          severity: 'high',
          message: `Security headers are weak (score: ${results.headers.score}%)`
        });
      }
    }

    // SSL Check
    if (checkSsl) {
      results.ssl = await checkSSL(url, { allowPrivate });
      completedChecks++;
      if (onProgress) onProgress(completedChecks, totalChecks, 'SSL check completed');

      if (!results.ssl.valid) {
        results.issues.push({
          type: 'ssl_invalid',
          severity: 'high',
          message: `SSL certificate invalid: ${results.ssl.error}`
        });
      } else if (results.ssl.certificate?.daysUntilExpiry < 30) {
        results.issues.push({
          type: 'ssl_expiring',
          severity: 'medium',
          message: `SSL certificate expires in ${results.ssl.certificate.daysUntilExpiry} days`
        });
      }
    }

    // Redirect Check
    if (checkRedirectChain) {
      results.redirects = await checkRedirects(url, { allowPrivate });
      completedChecks++;
      if (onProgress) onProgress(completedChecks, totalChecks, 'Redirect check completed');
      
      results.issues.push(...results.redirects.issues);
    }

    // Sensitive Paths
    if (checkPaths) {
      results.sensitivePaths = await checkSensitivePaths(url, { allowPrivate });
      completedChecks++;
      if (onProgress) onProgress(completedChecks, totalChecks, 'Sensitive path check completed');

      if (results.sensitivePaths.found.length > 0) {
        results.issues.push({
          type: 'sensitive_paths',
          severity: 'high',
          message: `${results.sensitivePaths.found.length} sensitive files/directories found`
        });
      }
    }

    // Calculate overall score
    let score = 100;
    results.issues.forEach(issue => {
      switch (issue.severity) {
        case 'high': score -= 25; break;
        case 'medium': score -= 15; break;
        case 'low': score -= 5; break;
      }
    });
    results.overallScore = Math.max(0, score);

  } catch (error) {
    results.issues.push({
      type: 'error',
      severity: 'high',
      message: `Check error: ${error.message}`
    });
  }

  return results;
}

module.exports = {
  checkUrl,
  checkSecurityHeaders,
  checkSSL,
  checkRedirects,
  checkSensitivePaths,
  SECURITY_HEADERS,
  SENSITIVE_PATHS
};
