import { test } from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import http from "node:http";
import { HttpTlsCollector, safeCheckHttpAndTls, SsrfError } from "../src/index.js";

function startLocalServer(handler: http.RequestListener) {
  return new Promise<{ server: http.Server; port: number }>((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (!address || typeof address === "string") {
        throw new Error("Expected numeric port");
      }
      resolve({ server, port: address.port });
    });
  });
}

test("HttpTlsCollector returns not_checked when url is null", async () => {
  const collector = new HttpTlsCollector();
  const output = await collector.collect({
    scanId: "11111111-1111-4111-8111-111111111111",
    url: null,
    repoUrl: null,
    logs: "",
  });
  assert.equal(output.status, "not_checked");
  assert.equal(output.collector, "http_tls");
});

test("HttpTlsCollector blocks loopback/private/metadata URLs with error status before connecting", async () => {
  let hits = 0;
  const { server, port } = await startLocalServer((_req, res) => {
    hits += 1;
    res.end("secret");
  });

  try {
    const collector = new HttpTlsCollector();
    for (const target of [
      `http://127.0.0.1:${port}/`,
      "http://169.254.169.254/latest/meta-data/",
      "http://[::1]/",
    ]) {
      const out = await collector.collect({
        scanId: "11111111-1111-4111-8111-111111111111",
        url: target,
        repoUrl: null,
        logs: "",
      });
      assert.equal(out.status, "error");
      assert.equal(out.data.ssrfBlocked, true);
    }
    assert.equal(hits, 0);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("safeCheckHttpAndTls prevents DNS rebinding and unsafe redirects while reading TLS certificate expiry", async () => {
  let dnsCalls = 0;
  const nowMs = Date.parse("2026-12-16T00:00:00.000Z");
  const validTo = "Dec 26 00:00:00 2026 GMT"; // 10 days after nowMs

  const fakeHttpsLib = {
    request(reqOptions: Record<string, unknown>, onResponse?: (res: http.IncomingMessage) => void) {
      const req = new EventEmitter() as http.ClientRequest;
      req.destroy = () => req;
      req.end = () => {
        const lookup = reqOptions.lookup as (
          h: string,
          o: { all?: boolean },
          cb: (err: null, addr: string, fam: number) => void
        ) => void;
        lookup(String(reqOptions.hostname), { all: false }, (_err, addr) => {
          assert.equal(addr, "93.184.216.34");
          const res = new EventEmitter() as http.IncomingMessage & {
            socket: { getPeerCertificate(): { valid_to: string; issuer: { O: string }; subject: { CN: string } } };
          };
          res.statusCode = 200;
          res.headers = {};
          res.destroy = () => res;
          res.socket = {
            getPeerCertificate: () => ({
              valid_to: validTo,
              issuer: { O: "Let's Encrypt" },
              subject: { CN: "app.example.com" },
            }),
          } as unknown as typeof res.socket;
          onResponse?.(res);
        });
        return req;
      };
      return req;
    },
  };

  const result = await safeCheckHttpAndTls("https://app.example.com", {
    nowFn: () => nowMs,
    dnsLookup: async () => {
      dnsCalls += 1;
      if (dnsCalls === 1) return [{ address: "93.184.216.34", family: 4 }];
      return [{ address: "127.0.0.1", family: 4 }];
    },
    httpsLib: fakeHttpsLib as unknown as typeof https,
  });

  assert.equal(dnsCalls, 1);
  assert.equal(result.statusCode, 200);
  assert.equal(result.tls.checked, true);
  assert.equal(result.tls.daysRemaining, 10);
  assert.equal(result.tls.issuer, "Let's Encrypt");

  // Redirect to internal IP must fail with SsrfError
  const redirectHttp = {
    request(_opts: unknown, onResponse?: (res: http.IncomingMessage) => void) {
      const req = new EventEmitter() as http.ClientRequest;
      req.destroy = () => req;
      req.end = () => {
        const res = new EventEmitter() as http.IncomingMessage;
        res.statusCode = 302;
        res.headers = { location: "http://127.0.0.1/admin" };
        res.destroy = () => res;
        onResponse?.(res);
        return req;
      };
      return req;
    },
  };

  await assert.rejects(
    () =>
      safeCheckHttpAndTls("http://public.example", {
        dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
        httpLib: redirectHttp as unknown as typeof http,
      }),
    SsrfError
  );
});
