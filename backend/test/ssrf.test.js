const { test } = require("node:test");
const assert = require("node:assert/strict");
const { EventEmitter } = require("node:events");
const http = require("node:http");
const { isBlockedIp, resolveAndValidateHost, safeFetch, SsrfError } = require("../lib/ssrf");
const { parseGithubRepo, validateAnalyzeBody } = require("../lib/validation");
const app = require("../server");

function startLocalServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, port, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

test("isBlockedIp blocks loopback, private, link-local, metadata, IPv4-mapped IPv6, and reserved ranges", () => {
  const blocked = [
    "127.0.0.1",
    "127.255.255.254",
    "10.0.0.1",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.10",
    "169.254.169.254",
    "100.64.0.1",
    "0.0.0.0",
    "224.0.0.1",
    "255.255.255.255",
    "::1",
    "::",
    "::ffff:127.0.0.1",
    "::ffff:7f00:1",
    "::ffff:169.254.169.254",
    "fe80::1",
    "fc00::1",
    "fd12:3456:789a::1",
  ];
  for (const ip of blocked) {
    assert.equal(isBlockedIp(ip), true, `Expected ${ip} to be blocked`);
  }

  const allowed = ["93.184.216.34", "8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"];
  for (const ip of allowed) {
    assert.equal(isBlockedIp(ip), false, `Expected ${ip} to be allowed`);
  }
});

test("safeFetch blocks loopback, decimal IP, IPv6 loopback, and internal hostnames before any socket connect", async () => {
  let internalHits = 0;
  const { server, port } = await startLocalServer((req, res) => {
    internalHits += 1;
    res.end("secret");
  });

  try {
    const targets = [
      `http://127.0.0.1:${port}/secret`,
      `http://localhost:${port}/secret`,
      `http://[::1]:${port}/secret`,
      `http://[::ffff:127.0.0.1]:${port}/secret`,
      `http://2130706433:${port}/secret`, // decimal 127.0.0.1
      "http://169.254.169.254/latest/meta-data/",
      "http://metadata.google.internal/computeMetadata/v1/",
    ];

    for (const target of targets) {
      await assert.rejects(() => safeFetch(target, { timeoutMs: 1000 }), SsrfError);
    }
    assert.equal(internalHits, 0);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("DNS rebinding: resolves DNS once and pins validated IP on the socket", async () => {
  let dnsCalls = 0;
  let capturedLookupResult = null;
  let capturedHostname = null;

  // Simulate an attacker's DNS server returning a public IP first, then 127.0.0.1 on any second lookup
  const rebindingDns = async () => {
    dnsCalls += 1;
    if (dnsCalls === 1) {
      return [{ address: "93.184.216.34", family: 4 }];
    }
    return [{ address: "127.0.0.1", family: 4 }];
  };

  // Mock http transport to inspect the exact lookup function passed for the TCP socket
  const fakeHttpLib = {
    request(reqOptions, onResponse) {
      capturedHostname = reqOptions.hostname;
      const req = new EventEmitter();
      req.destroy = () => {};
      req.end = () => {
        reqOptions.lookup(reqOptions.hostname, { all: false }, (err, address, family) => {
          capturedLookupResult = { err, address, family };
          const res = new EventEmitter();
          res.statusCode = 200;
          res.headers = {};
          res.resume = () => {};
          onResponse(res);
          res.emit("data", Buffer.from("ok"));
          res.emit("end");
        });
      };
      return req;
    },
  };

  const result = await safeFetch("http://rebind.attacker.example/health", {
    dnsLookup: rebindingDns,
    httpLib: fakeHttpLib,
    timeoutMs: 1000,
  });

  assert.equal(result.status, 200);
  assert.equal(dnsCalls, 1, "DNS must be resolved only once per hop");
  assert.equal(capturedHostname, "rebind.attacker.example");
  assert.deepEqual(capturedLookupResult, { err: null, address: "93.184.216.34", family: 4 });
});

test("safeFetch re-validates every redirect hop and blocks redirects to internal IPs or rebinding targets", async () => {
  let internalHits = 0;
  const { server, port } = await startLocalServer((req, res) => {
    internalHits += 1;
    res.end("internal-secret");
  });

  try {
    // Fake public server returning a 302 redirect to localhost or a rebinding domain
    const makeRedirectTransport = (locationHeader) => ({
      request(_reqOptions, onResponse) {
        const req = new EventEmitter();
        req.destroy = () => {};
        req.end = () => {
          const res = new EventEmitter();
          res.statusCode = 302;
          res.headers = { location: locationHeader };
          res.resume = () => {};
          onResponse(res);
        };
        return req;
      },
    });

    const dnsStub = async (host) => {
      if (host === "public.example") return [{ address: "93.184.216.34", family: 4 }];
      if (host === "rebind-hop2.example") return [{ address: "127.0.0.1", family: 4 }];
      return [];
    };

    await assert.rejects(
      () =>
        safeFetch("http://public.example/start", {
          dnsLookup: dnsStub,
          httpLib: makeRedirectTransport(`http://127.0.0.1:${port}/secret`),
        }),
      SsrfError
    );

    await assert.rejects(
      () =>
        safeFetch("http://public.example/start", {
          dnsLookup: dnsStub,
          httpLib: makeRedirectTransport("http://rebind-hop2.example/secret"),
        }),
      SsrfError
    );

    await assert.rejects(
      () =>
        safeFetch("http://public.example/start", {
          dnsLookup: dnsStub,
          httpLib: makeRedirectTransport("file:///etc/passwd"),
        }),
      SsrfError
    );

    assert.equal(internalHits, 0);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("safeFetch enforces maxRedirects limit", async () => {
  const loopTransport = {
    request(_reqOptions, onResponse) {
      const req = new EventEmitter();
      req.destroy = () => {};
      req.end = () => {
        const res = new EventEmitter();
        res.statusCode = 302;
        res.headers = { location: "http://public.example/next" };
        res.resume = () => {};
        onResponse(res);
      };
      return req;
    },
  };

  await assert.rejects(
    () =>
      safeFetch("http://public.example/start", {
        maxRedirects: 2,
        dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
        httpLib: loopTransport,
      }),
    /Too many redirects/
  );
});

test("safeFetch aborts hanging requests after timeoutMs", async () => {
  let destroyed = false;
  const hangingTransport = {
    request() {
      const req = new EventEmitter();
      req.destroy = (err) => {
        destroyed = true;
        req.emit("error", err);
      };
      req.end = () => {};
      return req;
    },
  };

  await assert.rejects(
    () =>
      safeFetch("http://public.example/slow", {
        timeoutMs: 40,
        dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
        httpLib: hangingTransport,
      }),
    /timed out/
  );
  assert.equal(destroyed, true);
});

test("parseGithubRepo blocks non-github SSRF URLs and handles .git URLs", () => {
  const valid = parseGithubRepo("https://github.com/Dilshad-shaik-14/NightLamp.git");
  assert.equal(valid.error, null);
  assert.equal(valid.value, "https://github.com/Dilshad-shaik-14/NightLamp");
  assert.equal(
    valid.rawPackageJsonUrl,
    "https://raw.githubusercontent.com/Dilshad-shaik-14/NightLamp/HEAD/package.json"
  );

  for (const badRepo of [
    "https://evil.com/github.com/org/repo",
    "http://127.0.0.1:8080/github.com/org/repo",
    "https://github.com/only-owner",
  ]) {
    const res = parseGithubRepo(badRepo);
    assert.ok(res.error, `Expected error for ${badRepo}`);
  }
});

test("POST /api/analyze rejects non-GitHub repo URLs with 400", async () => {
  const { server: apiServer, baseUrl } = await startLocalServer(app);
  try {
    const res = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ repo: "https://evil.com/github.com/a/b" }),
    });
    assert.equal(res.status, 400);
    const body = await res.json();
    assert.match(body.error, /github\.com/);
  } finally {
    await new Promise((resolve) => apiServer.close(resolve));
  }
});

test("resolveAndValidateHost rejects if any returned DNS record is private", async () => {
  await assert.rejects(
    () =>
      resolveAndValidateHost("dualstack.example", async () => [
        { address: "93.184.216.34", family: 4 },
        { address: "127.0.0.1", family: 4 },
      ]),
    SsrfError
  );
  const res = validateAnalyzeBody({ url: "https://example.com" });
  assert.equal(res.error, null);
});
