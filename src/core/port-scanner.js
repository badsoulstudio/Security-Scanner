const net = require('net');
const { resolvePublicAddress } = require('./target-guard');

// Common ports and services
const COMMON_PORTS = {
  21: 'FTP',
  22: 'SSH',
  23: 'Telnet',
  25: 'SMTP',
  53: 'DNS',
  80: 'HTTP',
  110: 'POP3',
  143: 'IMAP',
  443: 'HTTPS',
  445: 'SMB',
  993: 'IMAPS',
  995: 'POP3S',
  1433: 'MSSQL',
  1521: 'Oracle',
  3306: 'MySQL',
  3389: 'RDP',
  5432: 'PostgreSQL',
  5900: 'VNC',
  6379: 'Redis',
  8080: 'HTTP-Proxy',
  8443: 'HTTPS-Alt',
  27017: 'MongoDB'
};

/**
 * Scan a single port
 * @param {string} host - Target host
 * @param {number} port - Port to scan
 * @param {number} timeout - Connection timeout (ms)
 * @returns {Promise<object>} Port status
 */
function scanPort(host, port, timeout = 2000) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let banner = '';

    socket.setTimeout(timeout);

    socket.on('connect', () => {
      socket.write('HEAD / HTTP/1.0\r\n\r\n');
      
      setTimeout(() => {
        socket.destroy();
        resolve({
          port,
          status: 'open',
          service: COMMON_PORTS[port] || 'unknown',
          banner: banner.trim() || null
        });
      }, 500);
    });

    socket.on('data', (data) => {
      banner += data.toString();
    });

    socket.on('timeout', () => {
      socket.destroy();
      resolve({
        port,
        status: 'filtered',
        service: COMMON_PORTS[port] || 'unknown',
        banner: null
      });
    });

    socket.on('error', (err) => {
      socket.destroy();
      if (err.code === 'ECONNREFUSED') {
        resolve({
          port,
          status: 'closed',
          service: COMMON_PORTS[port] || 'unknown',
          banner: null
        });
      } else {
        resolve({
          port,
          status: 'filtered',
          service: COMMON_PORTS[port] || 'unknown',
          banner: null
        });
      }
    });

    socket.connect(port, host);
  });
}

/**
 * Scan port range in parallel
 * @param {string} host - Target host
 * @param {object} options - Scan options
 * @returns {Promise<object>} Scan results
 */
async function scanPorts(host, options = {}) {
  const {
    ports = Object.keys(COMMON_PORTS).map(Number),
    startPort = null,
    endPort = null,
    timeout = 2000,
    concurrency = 100,
    allowPrivate = true,
    onProgress = null
  } = options;

  // Resolve once, so every port is scanned on the address that was checked
  const target = allowPrivate ? host : await resolvePublicAddress(host);

  // Determine port list
  let portList = ports;
  if (startPort !== null && endPort !== null) {
    portList = [];
    for (let i = startPort; i <= endPort; i++) {
      portList.push(i);
    }
  }

  const results = {
    host,
    startTime: new Date().toISOString(),
    endTime: null,
    duration: null,
    totalPorts: portList.length,
    openPorts: [],
    closedPorts: [],
    filteredPorts: []
  };

  const startTime = Date.now();

  // Split ports into chunks and scan in parallel
  for (let i = 0; i < portList.length; i += concurrency) {
    const chunk = portList.slice(i, i + concurrency);
    const chunkResults = await Promise.all(
      chunk.map(port => scanPort(target, port, timeout))
    );

    chunkResults.forEach(result => {
      switch (result.status) {
        case 'open':
          results.openPorts.push(result);
          break;
        case 'closed':
          results.closedPorts.push(result);
          break;
        case 'filtered':
          results.filteredPorts.push(result);
          break;
      }
    });

    if (onProgress) {
      const scanned = Math.min(i + concurrency, portList.length);
      onProgress(scanned, portList.length, results.openPorts.length);
    }
  }

  results.endTime = new Date().toISOString();
  results.duration = Date.now() - startTime;

  // Sort open ports by port number
  results.openPorts.sort((a, b) => a.port - b.port);

  return results;
}

/**
 * Quick scan - common ports only
 */
async function quickScan(host, options = {}) {
  return scanPorts(host, {
    ...options,
    ports: Object.keys(COMMON_PORTS).map(Number)
  });
}

/**
 * Full scan - ports 1-1024
 */
async function fullScan(host, options = {}) {
  return scanPorts(host, {
    ...options,
    startPort: 1,
    endPort: 1024
  });
}

module.exports = {
  scanPort,
  scanPorts,
  quickScan,
  fullScan,
  COMMON_PORTS
};
