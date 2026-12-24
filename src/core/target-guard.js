const dns = require('dns');
const http = require('http');
const https = require('https');
const net = require('net');

// Address ranges that must not be reachable through the web API
const BLOCKED = new net.BlockList();
[
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8],
  ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24],
  ['192.88.99.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4]
].forEach(([address, prefix]) => BLOCKED.addSubnet(address, prefix, 'ipv4'));

// Only global unicast IPv6 (2000::/3) is public. These parts of it are not,
// or they embed an IPv4 address (6to4, Teredo).
const GLOBAL_V6 = new net.BlockList();
GLOBAL_V6.addSubnet('2000::', 3, 'ipv6');
const BLOCKED_V6 = new net.BlockList();
[['2001::', 23], ['2001:db8::', 32], ['2002::', 16], ['3fff::', 20]]
  .forEach(([address, prefix]) => BLOCKED_V6.addSubnet(address, prefix, 'ipv6'));

class BlockedTargetError extends Error {
  constructor(host) {
    super(`Target not allowed: ${host} is a private or reserved address`);
    this.name = 'BlockedTargetError';
    this.code = 'EBLOCKEDTARGET';
  }
}

function stripBrackets(host) {
  return String(host).replace(/^\[|\]$/g, '');
}

/**
 * True when an IP address is public. Anything that is not a valid IP is false.
 */
function isPublicAddress(ip) {
  const family = net.isIP(ip);
  if (family === 4) return !BLOCKED.check(ip, 'ipv4');
  if (family === 6) {
    return GLOBAL_V6.check(ip, 'ipv6') && !BLOCKED_V6.check(ip, 'ipv6');
  }
  return false;
}

/**
 * dns.lookup replacement that fails if any resolved address is not public.
 * The check runs on the addresses the socket connects to, so a DNS answer
 * that changes between check and connect cannot get past it.
 */
function guardedLookup(hostname, options, callback) {
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err);
    if (!addresses.length || !addresses.every(a => isPublicAddress(a.address))) {
      return callback(new BlockedTargetError(hostname));
    }
    if (options.all) return callback(null, addresses);
    return callback(null, addresses[0].address, addresses[0].family);
  });
}

/**
 * Resolve a host once and return a public IP to connect to.
 */
function resolvePublicAddress(host) {
  const name = stripBrackets(host);
  if (net.isIP(name)) {
    return isPublicAddress(name)
      ? Promise.resolve(name)
      : Promise.reject(new BlockedTargetError(name));
  }
  return new Promise((resolve, reject) => {
    guardedLookup(name, {}, (err, address) => (err ? reject(err) : resolve(address)));
  });
}

// Node skips `lookup` for IP literals, so those are checked here. Redirects
// open a new connection through the same agent and are checked as well.
function guardConnection(Base) {
  return class extends Base {
    createConnection(options, callback) {
      const host = stripBrackets(options.host);
      if (net.isIP(host) && !isPublicAddress(host)) {
        const socket = new net.Socket();
        process.nextTick(() => socket.destroy(new BlockedTargetError(host)));
        return socket;
      }
      return super.createConnection({ ...options, lookup: guardedLookup }, callback);
    }
  };
}

const GuardedHttpAgent = guardConnection(http.Agent);
const GuardedHttpsAgent = guardConnection(https.Agent);

/**
 * Agents for scan requests. Certificate errors are reported by the SSL check,
 * so they do not stop the other checks.
 */
function createAgents(allowPrivate = true) {
  const HttpAgent = allowPrivate ? http.Agent : GuardedHttpAgent;
  const HttpsAgent = allowPrivate ? https.Agent : GuardedHttpsAgent;
  return {
    httpAgent: new HttpAgent(),
    httpsAgent: new HttpsAgent({ rejectUnauthorized: false })
  };
}

module.exports = {
  BlockedTargetError,
  isPublicAddress,
  guardedLookup,
  resolvePublicAddress,
  createAgents
};
