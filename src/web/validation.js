const MAX_PORTS = 1000;
const MAX_TIMEOUT = 10000;
const DEFAULT_TIMEOUT = 2000;
const HOST_PATTERN = /^[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$/;
const LOOPBACK_HOSTS = ['127.0.0.1', 'localhost', '::1'];

class ValidationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ValidationError';
    this.status = 400;
  }
}

function parseHost(host) {
  if (!host) throw new ValidationError('Host parameter is required');
  if (typeof host !== 'string' || !HOST_PATTERN.test(host)) {
    throw new ValidationError('Invalid host format');
  }
  return host;
}

function parseUrl(url) {
  if (!url) throw new ValidationError('URL parameter is required');
  if (typeof url !== 'string') throw new ValidationError('Invalid URL format');
  const full = /^https?:\/\//i.test(url) ? url : 'https://' + url;
  try {
    return new URL(full).href;
  } catch {
    throw new ValidationError('Invalid URL format');
  }
}

function parsePort(value) {
  const port = Number(value);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new ValidationError('Ports must be whole numbers from 1 to 65535');
  }
  return port;
}

function parseTimeout(value) {
  const timeout = parseInt(value, 10);
  if (!Number.isFinite(timeout) || timeout < 1) return DEFAULT_TIMEOUT;
  return Math.min(timeout, MAX_TIMEOUT);
}

/**
 * Turn a port-scan request body into scan options, with at most MAX_PORTS ports.
 */
function parsePortOptions({ ports, startPort, endPort, timeout }) {
  const options = { timeout: parseTimeout(timeout) };

  if (ports) {
    const list = Array.isArray(ports) ? ports : String(ports).split(',');
    if (list.length > MAX_PORTS) {
      throw new ValidationError(`At most ${MAX_PORTS} ports per scan`);
    }
    options.ports = [...new Set(list.map(parsePort))];
  }
  if (startPort && endPort) {
    options.startPort = parsePort(startPort);
    options.endPort = Math.min(parsePort(endPort), options.startPort + MAX_PORTS - 1);
    if (options.endPort < options.startPort) {
      throw new ValidationError('endPort must not be lower than startPort');
    }
  }
  return options;
}

function isLoopbackHost(host) {
  return LOOPBACK_HOSTS.includes(String(host).toLowerCase().replace(/^\[|\]$/g, ''));
}

/**
 * True when a Host header names this machine. Rejecting others stops DNS
 * rebinding, where a website points its own domain at 127.0.0.1.
 */
function isLocalHostHeader(header) {
  return isLoopbackHost(String(header || '').replace(/:\d+$/, ''));
}

module.exports = {
  MAX_PORTS,
  ValidationError,
  parseHost,
  parseUrl,
  parsePortOptions,
  isLoopbackHost,
  isLocalHostHeader
};
