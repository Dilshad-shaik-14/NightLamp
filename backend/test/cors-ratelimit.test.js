const { test } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { createApp } = require("../server");

function startApp(options) {
  const app = createApp(options);
  return new Promise((resolve) => {
    const server = http.createServer(app);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, baseUrl: `http://127.0.0.1:${port}` });
    });
  });
}

test("CORS allows http://localhost:5173 by default and blocks disallowed origins", async () => {
  const { server, baseUrl } = await startApp({ rateLimitMax: 20 });
  try {
    const allowed = await fetch(`${baseUrl}/api/health`, {
      headers: { Origin: "http://localhost:5173" },
    });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.headers.get("access-control-allow-origin"), "http://localhost:5173");

    const blocked = await fetch(`${baseUrl}/api/health`, {
      headers: { Origin: "https://evil.example.com" },
    });
    assert.equal(blocked.status, 403);
    assert.equal(blocked.headers.get("access-control-allow-origin"), null);
    const body = await blocked.json();
    assert.equal(body.error, "CORS origin not allowed.");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("CORS honors ALLOWED_ORIGINS overrides", async () => {
  const previous = process.env.ALLOWED_ORIGINS;
  process.env.ALLOWED_ORIGINS = "https://nightlamp.vercel.app, https://staging.nightlamp.dev";
  const { server, baseUrl } = await startApp({ rateLimitMax: 20 });
  try {
    const allowed = await fetch(`${baseUrl}/api/health`, {
      headers: { Origin: "https://nightlamp.vercel.app" },
    });
    assert.equal(allowed.status, 200);
    assert.equal(allowed.headers.get("access-control-allow-origin"), "https://nightlamp.vercel.app");

    const blockedLocal = await fetch(`${baseUrl}/api/health`, {
      headers: { Origin: "http://localhost:5173" },
    });
    assert.equal(blockedLocal.status, 403);
  } finally {
    if (previous === undefined) delete process.env.ALLOWED_ORIGINS;
    else process.env.ALLOWED_ORIGINS = previous;
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Rate limiter enforces limit and ignores spoofed X-Forwarded-For when trustProxy is false", async () => {
  const { server, baseUrl } = await startApp({ rateLimitMax: 2, trustProxy: false });
  try {
    const r1 = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "X-Forwarded-For": "198.51.100.1" },
    });
    const r2 = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "X-Forwarded-For": "198.51.100.2" },
    });
    const r3 = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "X-Forwarded-For": "198.51.100.3" },
    });
    assert.equal(r1.status, 400);
    assert.equal(r2.status, 400);
    assert.equal(r3.status, 429);
    const body = await r3.json();
    assert.match(body.error, /Too many requests/);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("With trustProxy=1, separate real users have separate buckets and prepended X-Forwarded-For spoofing is blocked", async () => {
  const { server, baseUrl } = await startApp({ rateLimitMax: 2, trustProxy: 1 });
  try {
    // User A makes 2 requests (each with a different spoofed leftmost IP, same rightmost proxy-added IP)
    const a1 = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "X-Forwarded-For": "9.9.9.9, 203.0.113.10" },
    });
    const a2 = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "X-Forwarded-For": "8.8.8.8, 203.0.113.10" },
    });
    // User A's 3rd attempt with another spoofed leftmost IP still hits 429
    const a3 = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "X-Forwarded-For": "1.1.1.1, 203.0.113.10" },
    });
    assert.equal(a1.status, 400);
    assert.equal(a2.status, 400);
    assert.equal(a3.status, 429);

    // User B (different real IP behind proxy) is NOT blocked by User A's limit
    const b1 = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "X-Forwarded-For": "203.0.113.20" },
    });
    assert.equal(b1.status, 400);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

function requestWithHeaders(baseUrl, path, headers) {
  const target = new URL(path, baseUrl);
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: target.hostname,
        port: target.port,
        path: target.pathname,
        method: "GET",
        headers,
      },
      (res) => {
        res.resume();
        res.on("end", () => resolve({ status: res.statusCode, headers: res.headers }));
      }
    );
    req.on("error", reject);
    req.end();
  });
}

test("On Vercel without ALLOWED_ORIGINS, allows Vercel deployment/same-site origins and still blocks cross-site origins", async () => {
  const prevVercel = process.env.VERCEL;
  const prevProdUrl = process.env.VERCEL_PROJECT_PRODUCTION_URL;
  const prevVercelUrl = process.env.VERCEL_URL;
  const prevAllowed = process.env.ALLOWED_ORIGINS;

  process.env.VERCEL = "1";
  process.env.VERCEL_PROJECT_PRODUCTION_URL = "nightlamp-app.vercel.app";
  process.env.VERCEL_URL = "nightlamp-app-git-main.vercel.app";
  delete process.env.ALLOWED_ORIGINS;

  const { server, baseUrl } = await startApp({ rateLimitMax: 20 });
  try {
    // 1. Vercel production URL origin works even without ALLOWED_ORIGINS
    const prodRes = await fetch(`${baseUrl}/api/health`, {
      headers: { Origin: "https://nightlamp-app.vercel.app" },
    });
    assert.equal(prodRes.status, 200);
    assert.equal(
      prodRes.headers.get("access-control-allow-origin"),
      "https://nightlamp-app.vercel.app"
    );

    // 2. Same-site custom domain on Vercel works (matching Host + same-origin)
    const sameSiteRes = await requestWithHeaders(baseUrl, "/api/health", {
      Origin: "https://custom.nightlamp.dev",
      Host: "custom.nightlamp.dev",
      "X-Forwarded-Proto": "https",
      "Sec-Fetch-Site": "same-origin",
    });
    assert.equal(sameSiteRes.status, 200);
    assert.equal(
      sameSiteRes.headers["access-control-allow-origin"],
      "https://custom.nightlamp.dev"
    );

    // 3. Cross-origin attacker site is still blocked with 403
    const evilRes = await requestWithHeaders(baseUrl, "/api/health", {
      Origin: "https://evil.example.com",
      Host: "nightlamp-app.vercel.app",
      "X-Forwarded-Proto": "https",
      "Sec-Fetch-Site": "cross-site",
    });
    assert.equal(evilRes.status, 403);

    // 4. Spoofed cross-site Fetch Metadata is rejected even if Host matches Origin
    const crossSiteRes = await requestWithHeaders(baseUrl, "/api/health", {
      Origin: "https://custom.nightlamp.dev",
      Host: "custom.nightlamp.dev",
      "X-Forwarded-Proto": "https",
      "Sec-Fetch-Site": "cross-site",
    });
    assert.equal(crossSiteRes.status, 403);
  } finally {
    if (prevVercel === undefined) delete process.env.VERCEL;
    else process.env.VERCEL = prevVercel;
    if (prevProdUrl === undefined) delete process.env.VERCEL_PROJECT_PRODUCTION_URL;
    else process.env.VERCEL_PROJECT_PRODUCTION_URL = prevProdUrl;
    if (prevVercelUrl === undefined) delete process.env.VERCEL_URL;
    else process.env.VERCEL_URL = prevVercelUrl;
    if (prevAllowed === undefined) delete process.env.ALLOWED_ORIGINS;
    else process.env.ALLOWED_ORIGINS = prevAllowed;
    await new Promise((resolve) => server.close(resolve));
  }
});
