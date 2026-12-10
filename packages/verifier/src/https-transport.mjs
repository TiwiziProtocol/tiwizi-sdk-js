import https from "node:https";
import { lookup } from "node:dns/promises";
import { authorizeHttpsUrl, validateDnsAnswers } from "./network-policy.mjs";

/** Internal transport primitive. Caller must validate addresses before connecting. */
export function requestPinned(
  url,
  address,
  { maxBytes, connectMs, responseMs, ca, signal } = {},
) {
  return new Promise((resolve, reject) => {
    let connectTimer,
      responseTimer,
      done = false,
      req;
    const onAbort = () => req?.destroy(new Error("REQUEST_CANCELLED"));
    const finish = (error, data) => {
      if (done) return;
      done = true;
      clearTimeout(connectTimer);
      clearTimeout(responseTimer);
      signal?.removeEventListener("abort", onAbort);
      if (error) reject(error);
      else resolve(data);
    };
    req = https.request(
      url,
      {
        method: "GET",
        agent: false,
        rejectUnauthorized: true,
        servername: url.hostname,
        // Answer asynchronously, like a real resolver. A synchronous answer lets an immediate
        // connect failure (e.g. ENETUNREACH) be emitted before the request attaches its error
        // listener, which crashes the process instead of failing this resolution.
        lookup: (_host, opts, cb) =>
          setImmediate(() =>
            opts.all
              ? cb(null, [address])
              : cb(null, address.address, address.family),
          ),
        headers: {
          accept: "application/ld+json, application/json",
          "accept-encoding": "identity",
        },
        ...(ca ? { ca } : {}),
      },
      (res) => {
        clearTimeout(connectTimer);
        if (res.statusCode !== 200) {
          finish(new Error("HTTP_STATUS_DENIED"));
          res.destroy();
          return;
        }
        const type = String(res.headers["content-type"] ?? "").trim();
        if (
          !/^application\/(?:json|ld\+json)(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?$/i.test(
            type,
          )
        ) {
          res.destroy();
          finish(new Error("CONTENT_TYPE_DENIED"));
          return;
        }
        if (
          res.headers["content-encoding"] &&
          res.headers["content-encoding"].toLowerCase() !== "identity"
        ) {
          res.destroy();
          finish(new Error("CONTENT_ENCODING_DENIED"));
          return;
        }
        const length = res.headers["content-length"];
        if (length && (!/^\d+$/.test(length) || Number(length) > maxBytes)) {
          res.destroy();
          finish(new Error("DOCUMENT_TOO_LARGE"));
          return;
        }
        let size = 0;
        const chunks = [];
        res.on("data", (chunk) => {
          size += chunk.length;
          if (size > maxBytes) {
            finish(new Error("DOCUMENT_TOO_LARGE"));
            res.destroy();
          } else chunks.push(chunk);
        });
        res.on("end", () => finish(null, Buffer.concat(chunks)));
        res.on("error", (error) => finish(error));
        res.on("aborted", () => finish(new Error("RESPONSE_ABORTED")));
      },
    );
    if (signal?.aborted) {
      onAbort();
    } else {
      signal?.addEventListener("abort", onAbort, { once: true });
    }
    req.on("socket", (socket) =>
      socket.once("secureConnect", () => clearTimeout(connectTimer)),
    );
    req.on("error", (error) => finish(error));
    connectTimer = setTimeout(
      () => req.destroy(new Error("CONNECT_TIMEOUT")),
      connectMs,
    );
    responseTimer = setTimeout(
      () => req.destroy(new Error("RESPONSE_TIMEOUT")),
      responseMs,
    );
    req.end();
  });
}

/** Internal factory; dependency overrides are used only by the controlled tests. */
export function createTransport(
  {
    allowedUrls,
    allowedOrigins,
    maxBytes,
    connectMs,
    responseMs,
    dnsMs,
    maxConcurrent,
    ca,
    signal,
  },
  dependencies = {},
) {
  const resolve =
    dependencies.lookup ??
    ((host) => lookup(host, { all: true, verbatim: true }));
  const request = dependencies.request ?? requestPinned;
  let active = 0;
  return async (input) => {
    const url = authorizeHttpsUrl(input, allowedUrls, allowedOrigins);
    if (active >= maxConcurrent) throw new Error("RESOLVER_BUSY");
    active++;
    let release = true;
    try {
      let timer;
      const pending = Promise.resolve().then(() => resolve(url.hostname));
      const releaseAfterDns = () => {
        release = false;
        pending
          .finally(() => {
            active--;
          })
          .catch(() => {});
      };
      let rejectAbort;
      const onAbort = () => {
        releaseAfterDns();
        rejectAbort?.(new Error("REQUEST_CANCELLED"));
      };
      const dns = await Promise.race([
        pending,
        new Promise((_, reject) => {
          timer = setTimeout(() => {
            // Keep the concurrency slot occupied until the uncancellable system lookup settles.
            releaseAfterDns();
            reject(new Error("DNS_TIMEOUT"));
          }, dnsMs);
        }),
        new Promise((_, reject) => {
          if (!signal) return;
          rejectAbort = reject;
          if (signal.aborted) {
            onAbort();
          } else {
            signal.addEventListener("abort", onAbort, { once: true });
          }
        }),
      ]).finally(() => {
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
      });
      if (signal?.aborted) throw new Error("REQUEST_CANCELLED");
      const addresses = validateDnsAnswers(dns);
      return await request(url, addresses[0], {
        maxBytes,
        connectMs,
        responseMs,
        ca,
        signal,
      });
    } finally {
      if (release) active--;
    }
  };
}
