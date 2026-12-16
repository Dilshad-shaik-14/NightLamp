const dns = require("node:dns");
const http = require("node:http");
const https = require("node:https");
const net = require("node:net");

class SsrfError extends Error {
  constructor(message) {
    super(message);
    this.name = "SsrfError";
  }
}

function parseIpv4Octets(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map((p) => Number(p));
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octets;
}

function isBlockedIpv4(ip) {
  const octets = parseIpv4Octets(ip);
  if (!octets) return true;
  const [a, b, c] = octets;

  if (a === 0) return true; // 0.0.0.0/8 ("this network")
  if (a === 10) return true; // 10.0.0.0/8 (private)
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local / metadata)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 (private)
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && c === 2) return true; // 192.0.2.0/24 (TEST-NET-1)
  if (a === 192 && b === 168) return true; // 192.168.0.0/16 (private)
  if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 (benchmark)
  if (a === 198 && b === 51 && c === 100) return true; // 198.51.100.0/24 (TEST-NET-2)
  if (a === 203 && b === 0 && c === 113) return true; // 203.0.113.0/24 (TEST-NET-3)
  if (a >= 224) return true; // 224.0.0.0/4 (multicast) & 240.0.0.0/4 (reserved/broadcast)
  return false;
}

function expandIpv6Hextets(ip) {
  if (ip.includes("%")) return null; // Reject zone-scoped addresses (e.g. fe80::1%eth0)
  let normalized = ip.toLowerCase();

  // Convert trailing embedded IPv4 (e.g. ::ffff:127.0.0.1) to two hex groups
  const lastColon = normalized.lastIndexOf(":");
  if (lastColon !== -1 && normalized.slice(lastColon + 1).includes(".")) {
    const ipv4 = parseIpv4Octets(normalized.slice(lastColon + 1));
    if (!ipv4) return null;
    const hi = ((ipv4[0] << 8) | ipv4[1]).toString(16);
    const lo = ((ipv4[2] << 8) | ipv4[3]).toString(16);
    normalized = `${normalized.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = normalized.split("::");
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 1) return null;

  const groups = [...left, ...Array(missing).fill("0"), ...right];
  if (groups.length !== 8) return null;

  const hextets = groups.map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN));
  if (hextets.some((n) => Number.isNaN(n))) return null;
  return hextets;
}

function hextetsToIpv4(hi, lo) {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

function isBlockedIpv6(ip) {
  const h = expandIpv6Hextets(ip);
  if (!h) return true;

  const isAllZeroPrefix5 = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0;
  // :: (unspecified) and ::1 (loopback)
  if (isAllZeroPrefix5 && h[5] === 0 && h[6] === 0 && (h[7] === 0 || h[7] === 1)) {
    return true;
  }
  // ::ffff:0:0/96 (IPv4-mapped) or ::/96 (IPv4-compatible)
  if (isAllZeroPrefix5 && (h[5] === 0xffff || h[5] === 0)) {
    return isBlockedIpv4(hextetsToIpv4(h[6], h[7]));
  }
  // 64:ff9b::/96 (NAT64)
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
    return isBlockedIpv4(hextetsToIpv4(h[6], h[7]));
  }
  if ((h[0] & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
  if ((h[0] & 0xfe00) === 0xfc00) return true; // fc00::/7 unique local
  if ((h[0] & 0xff00) === 0xff00) return true; // ff00::/8 multicast
  if (h[0] === 0x2001 && h[1] === 0x0db8) return true; // 2001:db8::/32 documentation
  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true; // 100::/64 discard
  return false;
}

function isBlockedIp(ip) {
  const clean = ip.replace(/^\[|\]$/g, "");
  const version = net.isIP(clean);
  if (version === 4) return isBlockedIpv4(clean);
  if (version === 6) return isBlockedIpv6(clean);
  return true;
}

function isBlockedHostname(hostname) {
  const lower = hostname.toLowerCase().replace(/\.$/, "");
  return (
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal")
  );
}

/**
 * Resolve DNS once and verify every returned IP is public.
 * Returns the single pinned { address, family } that the socket must connect to.
 */
async function resolveAndValidateHost(hostname, dnsLookup = dns.promises.lookup) {
  const cleanHost = hostname.replace(/^\[|\]$/g, "");
  const ipVersion = net.isIP(cleanHost);
  if (ipVersion) {
    if (isBlockedIp(cleanHost)) {
      throw new SsrfError(`Blocked private or reserved IP address: ${cleanHost}`);
    }
    return { address: cleanHost, family: ipVersion };
  }

  if (isBlockedHostname(cleanHost)) {
    throw new SsrfError(`Blocked internal hostname: ${cleanHost}`);
  }

  const records = await dnsLookup(cleanHost, { all: true });
  if (!Array.isArray(records) || records.length === 0) {
    throw new SsrfError(`Could not resolve hostname: ${cleanHost}`);
  }

  for (const record of records) {
    if (!record || !record.address || isBlockedIp(record.address)) {
      throw new SsrfError(`Blocked private or reserved resolved IP for ${cleanHost}`);
    }
  }

  const chosen = records[0];
  return {
    address: chosen.address,
    family: chosen.family || net.isIP(chosen.address) || 4,
  };
}

function requestWithPinnedIp(parsedUrl, pinned, options) {
  const {
    method = "GET",
    headers = {},
    timeoutMs = 5000,
    maxBytes = 256 * 1024,
    readBody = true,
    httpLib = http,
    httpsLib = https,
  } = options;

  const transport = parsedUrl.protocol === "https:" ? httpsLib : httpLib;

  return new Promise((resolve, reject) => {
    let settled = false;
    let timer = null;

    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (err) reject(err);
      else resolve(value);
    };

    const req = transport.request(
      {
        protocol: parsedUrl.protocol,
        hostname: parsedUrl.hostname,
        port: parsedUrl.port || (parsedUrl.protocol === "https:" ? 443 : 80),
        path: `${parsedUrl.pathname}${parsedUrl.search}`,
        method,
        headers,
        // Pin socket connection strictly to the already-validated IP (prevents DNS rebinding).
        lookup: (_hostname, opts, cb) => {
          if (opts && opts.all) {
            return cb(null, [{ address: pinned.address, family: pinned.family }]);
          }
          return cb(null, pinned.address, pinned.family);
        },
      },
      (res) => {
        const status = res.statusCode || 0;
        const location = res.headers.location;
        if ([301, 302, 303, 307, 308].includes(status) && location) {
          res.resume();
          return finish(null, { status, location, headers: res.headers, text: "" });
        }

        if (!readBody) {
          finish(null, { status, location: null, headers: res.headers, text: "" });
          res.destroy();
          return;
        }

        const chunks = [];
        let totalBytes = 0;
        res.on("data", (chunk) => {
          totalBytes += chunk.length;
          if (totalBytes <= maxBytes) {
            chunks.push(chunk);
          } else {
            res.destroy();
            finish(new SsrfError("Response exceeded maximum allowed size."));
          }
        });
        res.on("end", () => {
          finish(null, {
            status,
            location: null,
            headers: res.headers,
            text: Buffer.concat(chunks).toString("utf8"),
          });
        });
        res.on("error", (err) => finish(err));
      }
    );

    timer = setTimeout(() => {
      req.destroy(new Error(`Request timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    req.on("error", (err) => finish(err));
    req.end();
  });
}

/**
 * Perform an HTTP(S) request while preventing SSRF, DNS rebinding, and unsafe redirects.
 */
async function safeFetch(targetUrl, options = {}) {
  const {
    maxRedirects = 3,
    dnsLookup = dns.promises.lookup,
    ...requestOptions
  } = options;

  let currentUrl = targetUrl;

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    let parsed;
    try {
      parsed = new URL(currentUrl);
    } catch {
      throw new SsrfError("Invalid target URL.");
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      throw new SsrfError(`Blocked non-HTTP protocol: ${parsed.protocol}`);
    }
    if (parsed.username || parsed.password) {
      throw new SsrfError("Credentials in URL are not allowed.");
    }

    const pinned = await resolveAndValidateHost(parsed.hostname, dnsLookup);
    const response = await requestWithPinnedIp(parsed, pinned, requestOptions);

    if (response.location) {
      if (hop === maxRedirects) {
        throw new SsrfError("Too many redirects.");
      }
      currentUrl = new URL(response.location, parsed).href;
      continue;
    }

    return {
      status: response.status,
      headers: response.headers,
      text: response.text,
      url: parsed.href,
    };
  }

  throw new SsrfError("Too many redirects.");
}

module.exports = {
  SsrfError,
  isBlockedIp,
  isBlockedHostname,
  resolveAndValidateHost,
  safeFetch,
};
