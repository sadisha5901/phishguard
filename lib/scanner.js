const tls = require('tls');
const dns = require('dns').promises;
const axios = require('axios');
const cheerio = require('cheerio');
const { validateSafeUrl } = require('./ssrf');

const MAX_HOPS = 8;
const MAX_BODY_BYTES = 1500000; // 1.5 MB cap for HTML
const MAX_ASSET_BYTES = 500000; // 500 KB cap per JS/CSS asset
const MAX_JS_ASSETS = 12;
const MAX_CSS_ASSETS = 6;

const SUSPICIOUS_KEYWORDS = [
  'login', 'signin', 'verify', 'verification', 'secure', 'update', 'account',
  'banking', 'wallet', 'airdrop', 'claim', 'reward', 'bonus', 'free',
  'whatsapp', 'paypal', 'binance', 'metamask', 'coinbase', 'facebook',
  'instagram', 'netflix', 'dialog', 'mobitel', 'combank', 'sampath', 'boc', 'hnb'
];

const HIGH_RISK_TLDS = [
  '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.click', '.loan', '.work', '.zip', '.mov'
];

const MALWARE_EXTENSIONS = ['.apk', '.exe', '.bat', '.cmd', '.ps1', '.vbs', '.scr', '.msi', '.jar'];

function getRegistrableDomain(hostname) {
  const parts = hostname.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return hostname.toLowerCase();
  const sldTwo = parts.slice(-2).join('.');
  const commonSecondLevel = new Set(['co.uk', 'com.au', 'co.in', 'lk', 'com.lk', 'ac.lk', 'gov.lk', 'org.uk']);
  if (commonSecondLevel.has(sldTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return sldTwo;
}

async function traceRedirects(startUrl) {
  const hops = [];
  let currentUrl = startUrl;
  let finalResponse = null;

  for (let i = 0; i < MAX_HOPS; i++) {
    const { parsed, resolvedIp } = await validateSafeUrl(currentUrl);
    const res = await axios.get(currentUrl, {
      maxRedirects: 0,
      timeout: 8000,
      maxContentLength: MAX_BODY_BYTES,
      validateStatus: () => true,
      responseType: 'text',
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; PhishGuardScanner/2.0)',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'
      }
    });

    hops.push({
      step: i + 1,
      url: currentUrl,
      hostname: parsed.hostname,
      ip: resolvedIp,
      status: res.status,
      server: res.headers['server'] || null
    });

    if (res.status >= 300 && res.status < 400 && res.headers.location) {
      currentUrl = new URL(res.headers.location, currentUrl).toString();
      continue;
    }

    finalResponse = res;
    break;
  }

  return { hops, finalUrl: currentUrl, finalResponse };
}

function inspectSSL(hostname) {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host: hostname, port: 443, servername: hostname, rejectUnauthorized: false, timeout: 4500 },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const authorized = socket.authorized;
          socket.end();
          if (!cert || !cert.subject) {
            return resolve({ present: false, error: 'No certificate presented' });
          }
          const validTo = cert.valid_to ? new Date(cert.valid_to) : null;
          const daysRemaining = validTo ? Math.floor((validTo - Date.now()) / 86400000) : null;
          resolve({
            present: true,
            authorized,
            subject: cert.subject?.CN || hostname,
            issuer: cert.issuer?.O || cert.issuer?.CN || 'Unknown',
            validFrom: cert.valid_from || null,
            validTo: cert.valid_to || null,
            daysRemaining,
            selfSigned: cert.issuer?.CN === cert.subject?.CN && !authorized
          });
        } catch (err) {
          socket.destroy();
          resolve({ present: false, error: err.message });
        }
      }
    );
    socket.on('timeout', () => {
      socket.destroy();
      resolve({ present: false, error: 'TLS handshake timeout' });
    });
    socket.on('error', (err) => {
      resolve({ present: false, error: err.message });
    });
  });
}

async function fetchRdap(domain) {
  try {
    const { data } = await axios.get(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      timeout: 4500,
      validateStatus: (s) => s === 200
    });
    const events = Array.isArray(data.events) ? data.events : [];
    const regEvent = events.find((e) => e.eventAction === 'registration');
    const expEvent = events.find((e) => e.eventAction === 'expiration');
    const createdDate = regEvent?.eventDate ? new Date(regEvent.eventDate) : null;
    const ageDays = createdDate ? Math.floor((Date.now() - createdDate.getTime()) / 86400000) : null;

    let registrar = null;
    if (Array.isArray(data.entities)) {
      const regEntity = data.entities.find((e) => Array.isArray(e.roles) && e.roles.includes('registrar'));
      const vcard = regEntity?.vcardArray?.[1];
      if (Array.isArray(vcard)) {
        const fn = vcard.find((v) => v[0] === 'fn');
        if (fn && fn[3]) registrar = fn[3];
      }
    }

    return {
      domain,
      createdAt: regEvent?.eventDate || null,
      expiresAt: expEvent?.eventDate || null,
      ageDays,
      registrar
    };
  } catch {
    return null;
  }
}

async function fetchIpInfo(ip) {
  try {
    const { data } = await axios.get(
      `http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,country,countryCode,isp,org,as,proxy,hosting`,
      { timeout: 4000 }
    );
    if (data && data.status === 'success') return data;
    return null;
  } catch {
    return null;
  }
}

async function fetchDnsInfo(hostname) {
  const [a, mx, txt] = await Promise.allSettled([
    dns.resolve4(hostname),
    dns.resolveMx(hostname),
    dns.resolveTxt(hostname)
  ]);
  const txtFlat = txt.status === 'fulfilled' ? txt.value.map((arr) => arr.join('')) : [];
  const hasSpf = txtFlat.some((t) => t.toLowerCase().includes('v=spf1'));
  return {
    a: a.status === 'fulfilled' ? a.value : [],
    mx: mx.status === 'fulfilled' ? mx.value.map((m) => m.exchange) : [],
    hasSpf
  };
}

function extractSnippet(text, regex) {
  const m = text.match(regex);
  if (!m) return null;
  const idx = m.index || 0;
  const start = Math.max(0, idx - 25);
  const end = Math.min(text.length, idx + m[0].length + 45);
  return text.slice(start, end).replace(/\s+/g, ' ').trim().slice(0, 120);
}

/**
 * Deep pattern scanner for JS/HTML/CSS code (backdoors, exfiltration, keyloggers, obfuscation, cloaking).
 */
function scanCodeForBackdoors(content, sourceLabel, type) {
  const hits = [];
  if (typeof content !== 'string' || !content) return hits;

  const rules = type === 'CSS'
    ? [
        { severity: 'medium', name: 'CSS External URL / Potential Tracking', regex: /url\(\s*['"]?https?:\/\/[^)'"\s]+/i },
        { severity: 'medium', name: 'CSS @import External Stylesheet', regex: /@import\s+(?:url\()?['"]?https?:\/\/[^)'"\s]+/i },
        { severity: 'low', name: 'Off-screen / Hidden Element Positioning', regex: /(?:left|top)\s*:\s*-\d{4,}px|opacity\s*:\s*0(?:\.0+)?\s*;/i }
      ]
    : [
        { severity: 'high', name: 'Telegram Bot Exfiltration Endpoint', regex: /https?:\/\/api\.telegram\.org\/bot[0-9A-Za-z:_-]+/i },
        { severity: 'high', name: 'Discord Webhook Exfiltration Endpoint', regex: /https?:\/\/(?:discord\.com|discordapp\.com)\/api\/webhooks\/[0-9A-Za-z/_-]+/i },
        { severity: 'high', name: 'Slack / Webhook.site Exfiltration', regex: /https?:\/\/(?:hooks\.slack\.com\/services|webhook\.site)\/[0-9A-Za-z/_-]+/i },
        { severity: 'high', name: 'Crypto Wallet Drainer / eth_sendTransaction', regex: /eth_sendTransaction|eth_signTypedData|seaport|walletconnect.*drain/i },
        { severity: 'high', name: 'Keylogger / Live Input Exfiltration', regex: /addEventListener\s*\(\s*['"](?:keydown|keyup|keypress|input)['"][\s\S]{0,220}(?:fetch|XMLHttpRequest|sendBeacon|Image)/i },
        { severity: 'high', name: 'Credential / Cookie / Storage Exfiltration', regex: /(?:document\.cookie|localStorage|sessionStorage)[\s\S]{0,160}(?:fetch\s*\(|XMLHttpRequest|sendBeacon|new\s+Image)/i },
        { severity: 'high', name: 'JS Obfuscator (_0x...) Backdoor Signature', regex: /_0x[a-f0-9]{4,6}\s*[(\[]/ },
        { severity: 'medium', name: 'eval() Dynamic Code Execution', regex: /\beval\s*\(/ },
        { severity: 'medium', name: 'new Function() Dynamic Execution', regex: /\bnew\s+Function\s*\(/ },
        { severity: 'medium', name: 'Base64 atob() Payload Decoding', regex: /\batob\s*\(/ },
        { severity: 'medium', name: 'String.fromCharCode Obfuscation', regex: /String\.fromCharCode\s*\(/ },
        { severity: 'medium', name: 'document.write(unescape(...)) Injection', regex: /document\.write\s*\(\s*unescape\s*\(/i },
        { severity: 'low', name: 'Programmatic window.location Redirect', regex: /window\.location(?:\.href|\.replace)?\s*[=(]/ }
      ];

  for (const rule of rules) {
    const snippet = extractSnippet(content, rule.regex);
    if (snippet) {
      hits.push({
        severity: rule.severity,
        source: sourceLabel,
        type,
        name: rule.name,
        snippet
      });
    }
  }

  return hits;
}

/**
 * Safely fetch an external JS or CSS asset with SSRF validation.
 */
async function fetchExternalAsset(assetUrl, type) {
  try {
    await validateSafeUrl(assetUrl);
    const res = await axios.get(assetUrl, {
      timeout: 4500,
      maxContentLength: MAX_ASSET_BYTES,
      maxRedirects: 3,
      responseType: 'text',
      validateStatus: (s) => s >= 200 && s < 400,
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; PhishGuardScanner/2.0)' }
    });
    const text = typeof res.data === 'string' ? res.data : '';
    const hits = scanCodeForBackdoors(text, assetUrl, type);
    return {
      type,
      url: assetUrl,
      sizeBytes: Buffer.byteLength(text, 'utf8'),
      hits
    };
  } catch (err) {
    return {
      type,
      url: assetUrl,
      sizeBytes: 0,
      error: err.message,
      hits: []
    };
  }
}

async function inspectHtmlAndAssets(html, finalUrl) {
  const result = {
    title: null,
    metaRefresh: null,
    forms: [],
    externalScripts: [],
    externalStylesheets: [],
    suspiciousDownloads: [],
    hiddenIframes: 0,
    exfiltrationEndpoints: [],
    obfuscationSignals: [],
    hasPasswordInput: false,
    hasCardOrOtpInput: false,
    deepAssets: [],
    deepHits: []
  };

  if (typeof html !== 'string' || !html.trim()) return result;

  const $ = cheerio.load(html);
  result.title = ($('title').first().text() || '').trim().slice(0, 140) || null;

  const metaRef = $('meta[http-equiv="refresh" i]').attr('content');
  if (metaRef) result.metaRefresh = metaRef.slice(0, 200);

  const finalHost = new URL(finalUrl).hostname;
  $('form').each((_, el) => {
    const action = ($(el).attr('action') || '').trim();
    const method = ($(el).attr('method') || 'GET').toUpperCase();
    const inputs = $(el).find('input');
    let hasPassword = false;
    let hasSensitive = false;
    inputs.each((__, inp) => {
      const type = ($(inp).attr('type') || '').toLowerCase();
      const name = ($(inp).attr('name') || $(inp).attr('id') || $(inp).attr('placeholder') || '').toLowerCase();
      if (type === 'password') hasPassword = true;
      if (/otp|pin|cvv|card|ssn|seed|phrase|mnemonic|pass/.test(name)) hasSensitive = true;
    });
    if (hasPassword) result.hasPasswordInput = true;
    if (hasSensitive) result.hasCardOrOtpInput = true;

    let externalTarget = false;
    if (action && /^https?:\/\//i.test(action)) {
      try {
        externalTarget = new URL(action).hostname !== finalHost;
      } catch {}
    }
    result.forms.push({ action: action || '(self)', method, hasPassword, hasSensitive, externalTarget });
  });

  $('input').each((_, inp) => {
    const type = ($(inp).attr('type') || '').toLowerCase();
    const name = ($(inp).attr('name') || $(inp).attr('id') || $(inp).attr('placeholder') || '').toLowerCase();
    if (type === 'password') result.hasPasswordInput = true;
    if (/otp|pin|cvv|card|seed|phrase|mnemonic/.test(name)) result.hasCardOrOtpInput = true;
  });

  // Collect JS & CSS URLs (both same-origin and 3rd-party)
  const jsUrls = new Set();
  const extScriptHosts = new Set();
  $('script[src]').each((_, el) => {
    const src = ($(el).attr('src') || '').trim();
    if (!src) return;
    try {
      const u = new URL(src, finalUrl);
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        jsUrls.add(u.toString());
        if (u.hostname !== finalHost) extScriptHosts.add(u.hostname);
      }
    } catch {}
  });
  result.externalScripts = Array.from(extScriptHosts).slice(0, 20);

  const cssUrls = new Set();
  $('link[rel~="stylesheet" i][href]').each((_, el) => {
    const href = ($(el).attr('href') || '').trim();
    if (!href) return;
    try {
      const u = new URL(href, finalUrl);
      if (u.protocol === 'http:' || u.protocol === 'https:') cssUrls.add(u.toString());
    } catch {}
  });
  result.externalStylesheets = Array.from(cssUrls).slice(0, MAX_CSS_ASSETS);

  // Hidden iframes
  $('iframe').each((_, el) => {
    const w = ($(el).attr('width') || '').trim();
    const h = ($(el).attr('height') || '').trim();
    const style = ($(el).attr('style') || '').toLowerCase();
    if (w === '0' || h === '0' || style.includes('display:none') || style.includes('display: none') || style.includes('visibility:hidden')) {
      result.hiddenIframes++;
    }
  });

  // Executable downloads
  const dlSet = new Set();
  $('a[href]').each((_, el) => {
    const href = ($(el).attr('href') || '').trim();
    if (!href) return;
    const lower = href.split('?')[0].toLowerCase();
    if (MALWARE_EXTENSIONS.some((ext) => lower.endsWith(ext))) {
      dlSet.add(href.slice(0, 160));
    }
  });
  result.suspiciousDownloads = Array.from(dlSet).slice(0, 10);

  // Scan main HTML + inline <script> + inline <style>
  const htmlHits = scanCodeForBackdoors(html, finalUrl, 'HTML');

  // Deep fetch & scan external JS and CSS files in parallel
  const jsList = Array.from(jsUrls).slice(0, MAX_JS_ASSETS);
  const cssList = Array.from(cssUrls).slice(0, MAX_CSS_ASSETS);
  const fetchedAssets = await Promise.all([
    ...jsList.map((u) => fetchExternalAsset(u, 'JS')),
    ...cssList.map((u) => fetchExternalAsset(u, 'CSS'))
  ]);

  result.deepAssets = [
    { type: 'HTML', url: finalUrl, sizeBytes: Buffer.byteLength(html, 'utf8'), hits: htmlHits },
    ...fetchedAssets
  ];

  const allHits = [...htmlHits];
  for (const asset of fetchedAssets) {
    if (asset.hits && asset.hits.length) {
      allHits.push(...asset.hits);
    }
  }
  result.deepHits = allHits;

  // Summarize exfiltration endpoints & obfuscation signals
  const exfilMatches = (html + '\n' + fetchedAssets.map((a) => a.hits.map((h) => h.snippet).join('\n')).join('\n'))
    .match(/https?:\/\/(?:api\.telegram\.org\/bot[0-9A-Za-z:_-]+|(?:discord\.com|discordapp\.com)\/api\/webhooks\/[0-9A-Za-z/_-]+)/g) || [];
  result.exfiltrationEndpoints = [...new Set(exfilMatches)].slice(0, 10);
  result.obfuscationSignals = [...new Set(allHits.map((h) => h.name))];

  return result;
}

async function analyzeUrl(rawInput) {
  let normalized = String(rawInput || '').trim();
  if (!/^https?:\/\//i.test(normalized)) {
    normalized = 'https://' + normalized;
  }

  const { hops, finalUrl, finalResponse } = await traceRedirects(normalized);
  const finalParsed = new URL(finalUrl);
  const finalHostname = finalParsed.hostname.toLowerCase();
  const finalIp = hops[hops.length - 1]?.ip || null;
  const registrable = getRegistrableDomain(finalHostname);

  const contentType = String(finalResponse?.headers?.['content-type'] || '');
  const htmlBody = contentType.includes('text/html') || typeof finalResponse?.data === 'string'
    ? (finalResponse?.data || '')
    : '';

  const [sslRes, rdapRes, ipRes, dnsRes, htmlRes] = await Promise.allSettled([
    finalParsed.protocol === 'https:' ? inspectSSL(finalHostname) : Promise.resolve({ present: false, error: 'Not HTTPS' }),
    fetchRdap(registrable),
    finalIp ? fetchIpInfo(finalIp) : Promise.resolve(null),
    fetchDnsInfo(finalHostname),
    inspectHtmlAndAssets(htmlBody, finalUrl)
  ]);

  const ssl = sslRes.status === 'fulfilled' ? sslRes.value : { present: false };
  const rdap = rdapRes.status === 'fulfilled' ? rdapRes.value : null;
  const ipInfo = ipRes.status === 'fulfilled' ? ipRes.value : null;
  const dnsInfo = dnsRes.status === 'fulfilled' ? dnsRes.value : { a: [], mx: [], hasSpf: false };
  const htmlAnalysis = htmlRes.status === 'fulfilled' ? htmlRes.value : await inspectHtmlAndAssets('', finalUrl);

  const headers = finalResponse?.headers || {};
  const securityHeaders = {
    hsts: Boolean(headers['strict-transport-security']),
    csp: Boolean(headers['content-security-policy']),
    xFrameOptions: Boolean(headers['x-frame-options']),
    xContentTypeOptions: Boolean(headers['x-content-type-options']),
    referrerPolicy: Boolean(headers['referrer-policy'])
  };

  const findings = [];
  let risk = 0;

  if (finalParsed.protocol !== 'https:') {
    risk += 20;
    findings.push({ severity: 'high', title: 'Insecure HTTP Connection', detail: 'Site does not use HTTPS encryption.' });
  } else if (ssl.present && (!ssl.authorized || ssl.selfSigned || (ssl.daysRemaining !== null && ssl.daysRemaining < 0))) {
    risk += 25;
    findings.push({ severity: 'high', title: 'Invalid or Expired SSL Certificate', detail: `Issuer: ${ssl.issuer}, Days remaining: ${ssl.daysRemaining}` });
  }

  if (finalHostname.includes('xn--')) {
    risk += 25;
    findings.push({ severity: 'high', title: 'Punycode / IDN Lookalike Domain', detail: 'Domain uses xn-- encoding, often used for homograph phishing.' });
  }

  if (HIGH_RISK_TLDS.some((tld) => finalHostname.endsWith(tld))) {
    risk += 15;
    findings.push({ severity: 'medium', title: 'High-Risk Free/Abused TLD', detail: `Domain uses a TLD frequently abused in phishing (${registrable}).` });
  }

  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => finalUrl.toLowerCase().includes(kw));
  if (matchedKeywords.length >= 2) {
    risk += 15;
    findings.push({ severity: 'medium', title: 'Phishing Keywords in URL', detail: `Matched: ${matchedKeywords.join(', ')}` });
  }

  if (hops.length > 2) {
    risk += 10;
    findings.push({ severity: 'medium', title: 'Multiple Redirect Hops', detail: `URL redirected ${hops.length - 1} times before reaching ${finalHostname}.` });
  }

  if (rdap && rdap.ageDays !== null && rdap.ageDays < 30) {
    risk += 25;
    findings.push({ severity: 'high', title: 'Newly Registered Domain', detail: `Domain is only ${rdap.ageDays} days old (created ${rdap.createdAt}).` });
  } else if (rdap && rdap.ageDays !== null && rdap.ageDays < 90) {
    risk += 10;
    findings.push({ severity: 'medium', title: 'Young Domain', detail: `Domain is ${rdap.ageDays} days old.` });
  }

  if (ipInfo && ipInfo.proxy) {
    risk += 10;
    findings.push({ severity: 'medium', title: 'Proxy / VPN / Tor Exit IP', detail: `Hosted on ${ipInfo.isp || 'unknown ISP'} (${ipInfo.country}).` });
  }

  const extForms = htmlAnalysis.forms.filter((f) => f.externalTarget && (f.hasPassword || f.hasSensitive));
  if (extForms.length > 0) {
    risk += 35;
    findings.push({
      severity: 'high',
      title: 'External Credential Harvesting Form',
      detail: `Password/OTP form submits data to an external domain: ${extForms.map((f) => f.action).join(', ')}`
    });
  } else if (htmlAnalysis.hasPasswordInput && finalParsed.protocol !== 'https:') {
    risk += 25;
    findings.push({ severity: 'high', title: 'Password Form Over Unencrypted HTTP', detail: 'Login form lacks HTTPS.' });
  }

  if (htmlAnalysis.hiddenIframes > 0) {
    risk += 20;
    findings.push({ severity: 'high', title: 'Hidden 0x0 Iframe Detected', detail: `Found ${htmlAnalysis.hiddenIframes} hidden iframe(s) in page HTML.` });
  }

  if (htmlAnalysis.suspiciousDownloads.length > 0) {
    risk += 25;
    findings.push({
      severity: 'high',
      title: 'Executable / Malware Download Links',
      detail: `Found links to: ${htmlAnalysis.suspiciousDownloads.join(', ')}`
    });
  }

  // Deep HTML/JS/CSS backdoor hits
  for (const hit of htmlAnalysis.deepHits || []) {
    if (hit.severity === 'high') risk += 30;
    else if (hit.severity === 'medium') risk += 10;
    else risk += 3;

    const shortSource = hit.source.split('/').pop() || hit.source;
    findings.push({
      severity: hit.severity,
      title: `[${hit.type}] ${hit.name} (${shortSource})`,
      detail: `Snippet: ${hit.snippet}`
    });
  }

  if (htmlAnalysis.metaRefresh) {
    risk += 10;
    findings.push({ severity: 'medium', title: 'HTML Meta-Refresh Redirect', detail: htmlAnalysis.metaRefresh });
  }

  const missingHeaders = Object.entries(securityHeaders).filter(([, v]) => !v).map(([k]) => k);
  if (missingHeaders.length >= 4) {
    risk += 5;
    findings.push({ severity: 'low', title: 'Missing Security Headers', detail: `Missing: ${missingHeaders.join(', ')}` });
  }

  if (findings.length === 0) {
    findings.push({ severity: 'info', title: 'No Obvious Phishing or Backdoor Indicators', detail: 'Deep HTML/JS/CSS, SSL, and redirect checks looked clean.' });
  }

  const riskScore = Math.min(100, risk);
  const verdict = riskScore >= 60 ? 'HIGH_RISK' : riskScore >= 25 ? 'SUSPICIOUS' : 'SAFE';
  const summary =
    verdict === 'HIGH_RISK'
      ? 'High risk of phishing, backdoor script, or credential exfiltration.'
      : verdict === 'SUSPICIOUS'
      ? 'Suspicious indicators found in page/assets. Proceed with caution.'
      : 'No major phishing or backdoor indicators found in deep HTML/JS/CSS scan.';

  return {
    inputUrl: rawInput,
    finalUrl,
    hostname: finalHostname,
    registrableDomain: registrable,
    httpStatus: finalResponse?.status || null,
    riskScore,
    verdict,
    summary,
    hops,
    ssl,
    rdap,
    ipInfo,
    dnsInfo,
    securityHeaders,
    htmlAnalysis,
    findings,
    scannedAt: new Date().toISOString()
  };
}

module.exports = { analyzeUrl };
