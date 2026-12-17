import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import {
  redactUrlSecrets,
  type Collector,
  type CollectorInput,
  type CollectorOutput,
} from "@nightlamp/shared";
import { createNotCheckedOutput } from "./index.js";

export class SsrfError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SsrfError";
  }
}

export interface PinnedAddress {
  address: string;
  family: 4 | 6;
}

export type DnsLookupFn = (
  hostname: string,
  options: { all: true }
) => Promise<Array<{ address: string; family: number }>>;

export interface HttpTlsCheckResult {
  finalUrl: string;
  statusCode: number;
  latencyMs: number;
  tls: {
    checked: boolean;
    validTo: string | null;
    daysRemaining: number | null;
    issuer: string | null;
    subject: string | null;
  };
}

export interface HttpTlsCollectorOptions {
  timeoutMs?: number;
  maxRedirects?: number;
  dnsLookup?: DnsLookupFn;
  httpLib?: Pick<typeof http, "request">;
  httpsLib?: Pick<typeof https, "request">;
  nowFn?: () => number;
}

function parseIpv4Octets(ip: string): number[] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map((p) => Number(p));
  if (octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return octets;
}

function isBlockedIpv4(ip: string): boolean {
  const octets = parseIpv4Octets(ip);
  if (!octets) return true;
  const [a, b, c] = octets;

  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function expandIpv6Hextets(ip: string): number[] | null {
  if (ip.includes("%")) return null;
  let normalized = ip.toLowerCase();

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

function hextetsToIpv4(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

function isBlockedIpv6(ip: string): boolean {
  const h = expandIpv6Hextets(ip);
  if (!h) return true;

  const isZeroPrefix5 = h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0 && h[4] === 0;
  if (isZeroPrefix5 && h[5] === 0 && h[6] === 0 && (h[7] === 0 || h[7] === 1)) {
    return true;
  }
  if (isZeroPrefix5 && (h[5] === 0xffff || h[5] === 0)) {
    return isBlockedIpv4(hextetsToIpv4(h[6], h[7]));
  }
  if (h[0] === 0x0064 && h[1] === 0xff9b && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) {
    return isBlockedIpv4(hextetsToIpv4(h[6], h[7]));
  }
  if ((h[0] & 0xffc0) === 0xfe80) return true;
  if ((h[0] & 0xfe00) === 0xfc00) return true;
  if ((h[0] & 0xff00) === 0xff00) return true;
  if (h[0] === 0x2001 && h[1] === 0x0db8) return true;
  if (h[0] === 0x0100 && h[1] === 0 && h[2] === 0 && h[3] === 0) return true;
  return false;
}

export function isBlockedIp(ip: string): boolean {
  const clean = ip.replace(/^\[|\]$/g, "");
  const version = net.isIP(clean);
  if (version === 4) return isBlockedIpv4(clean);
  if (version === 6) return isBlockedIpv6(clean);
  return true;
}

export function isBlockedHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/\.$/, "");
  return (
    lower === "localhost" ||
    lower.endsWith(".localhost") ||
    lower.endsWith(".local") ||
    lower.endsWith(".internal")
  );
}

export async function resolveAndValidateHost(
  hostname: string,
  dnsLookup: DnsLookupFn = dns.promises.lookup
): Promise<PinnedAddress> {
  const cleanHost = hostname.replace(/^\[|\]$/g, "");
  const ipVersion = net.isIP(cleanHost);
  if (ipVersion === 4 || ipVersion === 6) {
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
  const family = (chosen.family === 6 || net.isIP(chosen.address) === 6 ? 6 : 4) as 4 | 6;
  return { address: chosen.address, family };
}

interface PeerCertLike {
  valid_to?: string;
  subject?: { CN?: string };
  issuer?: { O?: string; CN?: string };
}

function extractTlsMetadata(
  res: http.IncomingMessage,
  isHttps: boolean,
  nowMs: number
): HttpTlsCheckResult["tls"] {
  if (!isHttps) {
    return { checked: false, validTo: null, daysRemaining: null, issuer: null, subject: null };
  }

  const socket = res.socket as { getPeerCertificate?: () => PeerCertLike } | null;
  if (!socket || typeof socket.getPeerCertificate !== "function") {
    return { checked: false, validTo: null, daysRemaining: null, issuer: null, subject: null };
  }

  const cert = socket.getPeerCertificate();
  if (!cert || !cert.valid_to) {
    return { checked: false, validTo: null, daysRemaining: null, issuer: null, subject: null };
  }

  const validToMs = Date.parse(cert.valid_to);
  const daysRemaining = Number.isNaN(validToMs)
    ? null
    : Math.floor((validToMs - nowMs) / 86_400_000);

  return {
    checked: true,
    validTo: Number.isNaN(validToMs) ? cert.valid_to : new Date(validToMs).toISOString(),
    daysRemaining,
    issuer: cert.issuer?.O || cert.issuer?.CN || null,
    subject: cert.subject?.CN || null,
  };
}

function probeSingleHop(
  parsedUrl: URL,
  pinned: PinnedAddress,
  options: Required<
    Pick<HttpTlsCollectorOptions, "timeoutMs" | "httpLib" | "httpsLib" | "nowFn">
  >
): Promise<{ statusCode: number; location: string | null; tls: HttpTlsCheckResult["tls"] }> {
  const isHttps = parsedUrl.protocol === "https:";
  const transport = isHttps ? options.httpsLib : options.httpLib;

  return new Promise((resolve, reject) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | null = null;

    const finish = (
      err: Error | null,
      val?: { statusCode: number; location: string | null; tls: HttpTlsCheckResult["tls"] }
    ) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (err) reject(err);
      else resolve(val!);
    };

    const req = transport.request(
      {
        protocol: parsedUrl.protocol,
        hostname: parsedUrl.hostname,
        port: parsedUrl.port || (isHttps ? 443 : 80),
        path: `${parsedUrl.pathname}${parsedUrl.search}`,
        method: "GET",
        // Pin socket to already-validated IP to prevent DNS rebinding
        lookup: ((_host: string, opts: dns.LookupOptions, cb: (...args: unknown[]) => void) => {
          if (opts && opts.all) {
            cb(null, [{ address: pinned.address, family: pinned.family }]);
            return;
          }
          cb(null, pinned.address, pinned.family);
        }) as unknown as typeof dns.lookup,
      },
      (res) => {
        const statusCode = res.statusCode ?? 0;
        const location = typeof res.headers.location === "string" ? res.headers.location : null;
        const tls = extractTlsMetadata(res, isHttps, options.nowFn());
        finish(null, { statusCode, location, tls });
        res.destroy();
      }
    );

    timer = setTimeout(() => {
      req.destroy(new Error(`Request timed out after ${options.timeoutMs}ms`));
    }, options.timeoutMs);

    req.on("error", (err) => finish(err instanceof Error ? err : new Error(String(err))));
    req.end();
  });
}

export async function safeCheckHttpAndTls(
  targetUrl: string,
  options: HttpTlsCollectorOptions = {}
): Promise<HttpTlsCheckResult> {
  const timeoutMs = options.timeoutMs ?? 5000;
  const maxRedirects = options.maxRedirects ?? 3;
  const dnsLookup = options.dnsLookup ?? dns.promises.lookup;
  const httpLib = options.httpLib ?? http;
  const httpsLib = options.httpsLib ?? https;
  const nowFn = options.nowFn ?? Date.now;

  let currentUrl = targetUrl.trim();
  const start = nowFn();

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    let parsed: URL;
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
    const res = await probeSingleHop(parsed, pinned, { timeoutMs, httpLib, httpsLib, nowFn });

    if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.location) {
      if (hop === maxRedirects) {
        throw new SsrfError("Too many redirects.");
      }
      currentUrl = new URL(res.location, parsed).href;
      continue;
    }

    return {
      finalUrl: parsed.href,
      statusCode: res.statusCode,
      latencyMs: Math.max(0, nowFn() - start),
      tls: res.tls,
    };
  }

  throw new SsrfError("Too many redirects.");
}

export class HttpTlsCollector implements Collector {
  readonly name = "http_tls" as const;
  private readonly options: HttpTlsCollectorOptions;

  constructor(options: HttpTlsCollectorOptions = {}) {
    this.options = options;
  }

  async collect(input: CollectorInput): Promise<CollectorOutput> {
    if (!input.url) {
      return createNotCheckedOutput("http_tls", "No target URL provided.");
    }

    try {
      const result = await safeCheckHttpAndTls(input.url, this.options);
      const tlsSummary =
        result.tls.checked && result.tls.daysRemaining !== null
          ? `, TLS expires in ${result.tls.daysRemaining}d (${result.tls.validTo})`
          : "";

      return {
        collector: "http_tls",
        status: "checked",
        summary: `HTTP ${result.statusCode} in ${result.latencyMs}ms${tlsSummary}`,
        data: {
          reachable: true,
          url: redactUrlSecrets(input.url),
          finalUrl: redactUrlSecrets(result.finalUrl),
          statusCode: result.statusCode,
          latencyMs: result.latencyMs,
          tls: result.tls,
        },
      };
    } catch (err) {
      if (err instanceof SsrfError) {
        return {
          collector: "http_tls",
          status: "error",
          summary: err.message,
          data: { url: redactUrlSecrets(input.url), ssrfBlocked: true, error: err.message },
        };
      }

      const message = err instanceof Error ? err.message : "Endpoint unreachable";
      const isTlsFailure = /cert|tls|ssl|handshake|self[- ]signed|expired/i.test(message);
      return {
        collector: "http_tls",
        status: "checked",
        summary: `Endpoint unreachable: ${message}`,
        data: {
          reachable: false,
          url: redactUrlSecrets(input.url),
          tlsError: isTlsFailure,
          errorMessage: message,
        },
      };
    }
  }
}
