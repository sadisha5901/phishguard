const dns = require('dns').promises;
const net = require('net');

function isPrivateIP(ip) {
  if (!ip) return true;
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0) return true;
    if (a === 10) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a >= 224) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const norm = ip.toLowerCase();
    if (norm === '::1' || norm === '::') return true;
    if (norm.startsWith('fc') || norm.startsWith('fd')) return true;
    if (norm.startsWith('fe80')) return true;
    if (norm.startsWith('::ffff:')) {
      return isPrivateIP(norm.replace('::ffff:', ''));
    }
    return false;
  }
  return true;
}

async function validateSafeUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid URL format. Include http:// or https://');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only HTTP and HTTPS URLs are supported.');
  }

  const hostname = parsed.hostname;
  if (!hostname || hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    throw new Error('Local or internal hostnames are blocked for security.');
  }

  if (net.isIP(hostname)) {
    if (isPrivateIP(hostname)) {
      throw new Error('Private or reserved IP addresses are blocked.');
    }
    return { parsed, resolvedIp: hostname };
  }

  let records;
  try {
    records = await dns.lookup(hostname, { all: true });
  } catch {
    throw new Error(`Could not resolve domain: ${hostname}`);
  }

  if (!records || records.length === 0) {
    throw new Error(`No DNS records found for ${hostname}`);
  }

  for (const rec of records) {
    if (isPrivateIP(rec.address)) {
      throw new Error('Target resolves to a private or reserved IP address.');
    }
  }

  return { parsed, resolvedIp: records[0].address };
}

module.exports = { isPrivateIP, validateSafeUrl };
