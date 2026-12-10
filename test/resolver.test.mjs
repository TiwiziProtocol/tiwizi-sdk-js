import { test } from "node:test";
import assert from "node:assert/strict";
import { createOfflineResolver } from "../packages/verifier/src/resolver.mjs";
test("offline resolver rejects unknown and malicious network targets", async () => {
  const loader = createOfflineResolver(
    new Map([["urn:allowed", { value: "pinned" }]]),
  );
  for (const url of [
    "http://127.0.0.1/",
    "https://169.254.169.254/",
    "https://[::1]/",
    "file:///etc/passwd",
    "https://example.org/redirect",
  ])
    await assert.rejects(loader(url), /RESOLUTION_DENIED/);
  const loaded = await loader("urn:allowed");
  loaded.document.value = "changed";
  assert.equal((await loader("urn:allowed")).document.value, "pinned");
});
test("offline resolver bounds pinned documents and capacity", () => {
  assert.throws(
    () =>
      createOfflineResolver(new Map([["x", { v: "x".repeat(100) }]]), {
        maxBytes: 50,
      }),
    /TOO_LARGE/,
  );
  assert.throws(
    () =>
      createOfflineResolver(
        new Map([
          ["a", {}],
          ["b", {}],
        ]),
        { maxDocuments: 1 },
      ),
    /CAPACITY/,
  );
});

test("HTTPS policy denies special, private, mapped, and ambiguous network addresses", async () => {
  const { isPublicAddress, validateDnsAnswers, authorizeHttpsUrl } =
    await import("../packages/verifier/src/network-policy.mjs");
  for (const ip of [
    "127.0.0.1",
    "169.254.169.254",
    "10.0.0.1",
    "192.168.1.1",
    "100.64.0.1",
    "198.51.100.1",
    "0.0.0.0",
    "224.1.1.1",
    "::1",
    "fe80::1",
    "fc00::1",
    "::ffff:8.8.8.8",
    "2001:db8::1",
    "2002:808:808::1",
    "fe80::1%eth0",
  ])
    assert.equal(isPublicAddress(ip), false, ip);
  for (const ip of ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"])
    assert.equal(isPublicAddress(ip), true, ip);
  assert.throws(
    () =>
      validateDnsAnswers([
        { address: "8.8.8.8", family: 4 },
        { address: "127.0.0.1", family: 4 },
      ]),
    /DNS_ADDRESS_DENIED/,
  );
  const ordinary = "https://example.org/user1/foo";
  assert.equal(
    authorizeHttpsUrl(
      ordinary,
      new Set([ordinary]),
      new Set(["https://example.org"]),
    ).href,
    ordinary,
  );
  for (const bad of [
    "https://example.org/space here",
    "https://example.org/a\u0001b",
    "https://example.org/\\path",
  ]) {
    assert.throws(() =>
      authorizeHttpsUrl(bad, new Set([bad]), new Set(["https://example.org"])),
    );
  }
  const urls = new Set(["https://example.org/controller"]),
    origins = new Set(["https://example.org"]);
  assert.equal(
    authorizeHttpsUrl("https://example.org/controller", urls, origins).hostname,
    "example.org",
  );
  for (const url of [
    "http://example.org/controller",
    "https://example.org:444/controller",
    "https://user@example.org/controller",
    "https://127.0.0.1/controller",
    "https://example.org/unknown",
  ])
    assert.throws(() => authorizeHttpsUrl(url, urls, origins));
});

test("HTTPS transport pins the validated destination and rejects mixed DNS and rebinding", async () => {
  const { createTransport } =
    await import("../packages/verifier/src/https-transport.mjs");
  let resolutions = 0,
    received;
  const config = {
    allowedUrls: new Set(["https://example.org/controller"]),
    allowedOrigins: new Set(["https://example.org"]),
    maxBytes: 1024,
    connectMs: 100,
    responseMs: 200,
    dnsMs: 100,
    maxConcurrent: 1,
  };
  const secure = createTransport(config, {
    lookup: async () => {
      resolutions++;
      return [
        { address: resolutions === 1 ? "8.8.8.8" : "127.0.0.1", family: 4 },
      ];
    },
    request: async (_url, address) => {
      received = address;
      return Buffer.from("{}");
    },
  });
  await secure("https://example.org/controller");
  assert.deepEqual(received, { address: "8.8.8.8", family: 4 });
  await assert.rejects(
    secure("https://example.org/controller"),
    /DNS_ADDRESS_DENIED/,
  );
  const mixed = createTransport(config, {
    lookup: async () => [
      { address: "8.8.8.8", family: 4 },
      { address: "169.254.169.254", family: 4 },
    ],
    request: async () => {
      throw Error("must not connect");
    },
  });
  await assert.rejects(
    mixed("https://example.org/controller"),
    /DNS_ADDRESS_DENIED/,
  );
  const slow = createTransport(
    { ...config, dnsMs: 10 },
    { lookup: () => new Promise(() => {}) },
  );
  await assert.rejects(slow("https://example.org/controller"), /DNS_TIMEOUT/);
  await assert.rejects(slow("https://example.org/controller"), /RESOLVER_BUSY/);
});

test("real TLS connections enforce pinned address, certificate, hostname, headers and bounds", async () => {
  const { requestPinned } =
    await import("../packages/verifier/src/https-transport.mjs");
  const { mkdtemp, readFile, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const { execFileSync } = await import("node:child_process");
  const https = await import("node:https");
  const dir = await mkdtemp(join(tmpdir(), "resolver-tls-"));
  let server;
  try {
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        join(dir, "key.pem"),
        "-out",
        join(dir, "cert.pem"),
        "-days",
        "1",
        "-subj",
        "/CN=resolver.test",
        "-addext",
        "subjectAltName=DNS:resolver.test",
      ],
      { stdio: "ignore" },
    );
    const key = await readFile(join(dir, "key.pem")),
      cert = await readFile(join(dir, "cert.pem"));
    server = https.createServer({ key, cert }, (req, res) => {
      if (req.url === "/loop") {
        res.writeHead(302, { location: "/loop" });
        res.end();
      } else if (req.url === "/redirect") {
        res.writeHead(302, { location: "https://127.0.0.1/" });
        res.end();
      } else if (req.url === "/zip") {
        res.writeHead(200, {
          "content-type": "application/json",
          "content-encoding": "gzip",
        });
        res.end("x");
      } else if (req.url === "/type") {
        res.writeHead(200, { "content-type": "text/html" });
        res.end("x");
      } else if (req.url === "/large") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end("x".repeat(2048));
      } else if (req.url === "/stall") {
        /* exercise the total response deadline */
      } else {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            peer: req.socket.remoteAddress,
            cookie: req.headers.cookie ?? null,
            authorization: req.headers.authorization ?? null,
          }),
        );
      }
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = server.address().port,
      address = { address: "127.0.0.1", family: 4 };
    const options = {
      maxBytes: 1024,
      connectMs: 500,
      responseMs: 150,
      ca: cert,
    };
    const url = (path, host = "resolver.test") =>
      new URL(`https://${host}:${port}${path}`);
    const doc = JSON.parse(await requestPinned(url("/"), address, options));
    assert.equal(doc.peer, "127.0.0.1");
    assert.equal(doc.cookie, null);
    assert.equal(doc.authorization, null);
    await assert.rejects(
      requestPinned(url("/"), address, { ...options, ca: undefined }),
    );
    await assert.rejects(
      requestPinned(url("/", "wrong.test"), address, options),
    );
    for (const [path, reason] of [
      ["/redirect", /HTTP_STATUS_DENIED/],
      ["/loop", /HTTP_STATUS_DENIED/],
      ["/zip", /CONTENT_ENCODING_DENIED/],
      ["/type", /CONTENT_TYPE_DENIED/],
      ["/large", /DOCUMENT_TOO_LARGE/],
      ["/stall", /RESPONSE_TIMEOUT/],
    ])
      await assert.rejects(requestPinned(url(path), address, options), reason);
  } finally {
    if (server) await new Promise((resolve) => server.close(resolve));
    await rm(dir, { recursive: true, force: true });
  }
});

test("HTTPS mode requires explicit enablement and contexts stay pinned", async () => {
  const { createHttpsResolver } =
    await import("../packages/verifier/src/resolver.mjs");
  await assert.rejects(
    createHttpsResolver({
      documents: new Map(),
      allowedUrls: new Set(),
      allowedOrigins: new Set(),
    }),
    /HTTPS_RESOLUTION_DISABLED/,
  );
  const loader = await createHttpsResolver({
    enabled: true,
    documents: new Map([["urn:context", { "@context": {} }]]),
    allowedUrls: new Set(),
    allowedOrigins: new Set(),
  });
  assert.throws(
    () =>
      loader.assertContexts({
        "@context": ["https://unknown.example/context"],
      }),
    /CONTEXT_NOT_PINNED/,
  );
  loader.assertContexts({ "@context": ["urn:context"] });
  await assert.rejects(loader("https://example.org/"), /RESOLUTION_DENIED/);
  await assert.rejects(
    createHttpsResolver({
      enabled: true,
      documents: new Map([
        [
          "urn:context",
          { "@context": { "@import": "https://example.org/context" } },
        ],
      ]),
      allowedUrls: new Set(["https://example.org/context"]),
      allowedOrigins: new Set(["https://example.org"]),
    }),
    /CONTEXT_NOT_PINNED/,
  );
});

test("HTTPS resolver bounds cache, expires entries, and rejects invalid or unpinned documents", async () => {
  const { createHttpsResolverInternal } =
    await import("../packages/verifier/src/resolver-internal.mjs");
  const one = "https://example.org/one",
    two = "https://example.org/two",
    bad = "https://example.org/bad";
  const reads = new Map();
  const loader = await createHttpsResolverInternal(
    {
      enabled: true,
      documents: new Map([["urn:context", { "@context": {} }]]),
      allowedUrls: new Set([one, two, bad]),
      allowedOrigins: new Set(["https://example.org"]),
      cacheTtlMs: 30,
      maxCacheEntries: 1,
    },
    {
      lookup: async () => [{ address: "8.8.8.8", family: 4 }],
      request: async (url) => {
        reads.set(url.href, (reads.get(url.href) ?? 0) + 1);
        return Buffer.from(
          url.href === bad
            ? "{not-json"
            : JSON.stringify({ id: url.href, "@context": "urn:context" }),
        );
      },
    },
  );
  const first = await loader(one);
  first.document.id = "changed";
  assert.equal((await loader(one)).document.id, one);
  assert.equal(reads.get(one), 1);
  await loader(two);
  await loader(one);
  assert.equal(reads.get(one), 2);
  await new Promise((resolve) => setTimeout(resolve, 40));
  await loader(one);
  assert.equal(reads.get(one), 3);
  await assert.rejects(loader(bad), /DOCUMENT_JSON_INVALID/);
  const malicious = await createHttpsResolverInternal(
    {
      enabled: true,
      documents: new Map(),
      allowedUrls: new Set([one]),
      allowedOrigins: new Set(["https://example.org"]),
    },
    {
      lookup: async () => [{ address: "8.8.8.8", family: 4 }],
      request: async () =>
        Buffer.from('{"@context":"https://example.org/one"}'),
    },
  );
  await assert.rejects(malicious(one), /CONTEXT_NOT_PINNED/);
});

test("TLS handshake has a connection deadline", async () => {
  const net = await import("node:net");
  const { requestPinned } =
    await import("../packages/verifier/src/https-transport.mjs");
  const sockets = new Set();
  const server = net.createServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const url = new URL(`https://resolver.test:${server.address().port}/`);
    await assert.rejects(
      requestPinned(
        url,
        { address: "127.0.0.1", family: 4 },
        { maxBytes: 1024, connectMs: 40, responseMs: 500 },
      ),
      /CONNECT_TIMEOUT/,
    );
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("synthetic HTTPS demo independently verifies fetched and rejected status", async () => {
  const { execFile } = await import("node:child_process");
  const { promisify } = await import("node:util");
  const { stdout } = await promisify(execFile)(
    process.execPath,
    ["examples/resolver-demo.mjs"],
    { timeout: 15000 },
  );
  const result = JSON.parse(stdout);
  assert.equal(result.proof, "valid");
  assert.equal(result.status, "active");
  assert.equal(result.unauthorizedKey, "invalid");
  assert.equal(result.missingRollbackStore, "unknown");
  assert.equal(result.invalidStatus, "unknown");
  assert.equal(result.staleStatus, "unknown");
  assert.equal(result.rollbackStatus, "unknown");
  assert.equal(result.cachedStale, "unknown");
  assert.equal(result.cachedRollback, "unknown");
  assert.equal(result.unavailable, "unknown");
});

test("HTTPS fragment dereferencing validates the controller, method and authorization", async () => {
  const { createHttpsResolverInternal } =
    await import("../packages/verifier/src/resolver-internal.mjs");
  const { generate } = await import("@digitalbazaar/ed25519-multikey");
  const issuer = "https://issuer.example.org/issuer";
  const key = await generate({ controller: issuer });
  const method = await key.export({ publicKey: true, includeContext: true });
  const didContext = "https://www.w3.org/ns/did/v1";
  const multikeyContext = "https://w3id.org/security/multikey/v1";
  let controller = {
    "@context": [didContext, multikeyContext],
    id: issuer,
    verificationMethod: [method],
    assertionMethod: [method.id],
  };
  const requests = [];
  const makeLoader = (allowedUrls = [issuer]) =>
    createHttpsResolverInternal(
      {
        enabled: true,
        documents: new Map([
          [didContext, { "@context": {} }],
          [multikeyContext, { "@context": {} }],
        ]),
        allowedUrls: new Set(allowedUrls),
        allowedOrigins: new Set(["https://issuer.example.org"]),
        maxCacheEntries: 0,
      },
      {
        lookup: async () => [{ address: "1.1.1.1", family: 4 }],
        request: async (url) => {
          requests.push(url.href);
          return Buffer.from(JSON.stringify(controller));
        },
      },
    );
  const loader = await makeLoader();
  assert.deepEqual((await loader(method.id)).document, method);
  assert.deepEqual(requests, [issuer]);
  await assert.rejects(
    loader(`${issuer}#missing`),
    /VERIFICATION_METHOD_INVALID/,
  );
  await assert.rejects((await makeLoader([]))(method.id), /RESOLUTION_DENIED/);
  await assert.rejects(loader(`${issuer}#%ZZ`), /RESOLVER_URL_INVALID/);
  controller = { ...controller, id: `${issuer}-other` };
  await assert.rejects(loader(method.id), /CONTROLLER_INVALID/);
  controller = { ...controller, id: issuer, assertionMethod: [] };
  await assert.rejects(loader(method.id), /CONTROLLER_INVALID/);
  controller = { ...controller, assertionMethod: [`${issuer}#other`] };
  await assert.rejects(loader(method.id), /KEY_NOT_AUTHORIZED/);
  controller = { ...controller, assertionMethod: [method.id, method.id] };
  await assert.rejects(loader(method.id), /CONTROLLER_INVALID/);
  controller = {
    ...controller,
    assertionMethod: [method.id],
    verificationMethod: [method, method],
  };
  await assert.rejects(loader(method.id), /VERIFICATION_METHOD_INVALID/);
  controller = {
    ...controller,
    verificationMethod: [{ ...method, publicKeyMultibase: "zInvalid" }],
  };
  await assert.rejects(loader(method.id), /VERIFICATION_METHOD_INVALID/);
});
