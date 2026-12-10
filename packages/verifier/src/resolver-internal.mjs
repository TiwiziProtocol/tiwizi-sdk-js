import { createOfflineResolver } from "./resolver.mjs";

/** Explicit operator opt-in; only exact configured HTTPS documents can be retrieved. */
export async function createHttpsResolverInternal(
  {
    enabled = false,
    documents,
    allowedUrls,
    allowedOrigins,
    maxBytes = 1500000,
    maxDocuments = 64,
    maxCacheEntries = 32,
    cacheTtlMs = 60000,
    maxConcurrent = 4,
    connectMs = 3000,
    responseMs = 5000,
    dnsMs = 3000,
    ca,
    signal,
  } = {},
  dependencies = {},
) {
  if (enabled !== true) throw new Error("HTTPS_RESOLUTION_DISABLED");
  if (
    !(documents instanceof Map) ||
    !(allowedUrls instanceof Set) ||
    !(allowedOrigins instanceof Set) ||
    !Number.isSafeInteger(maxBytes) ||
    maxBytes < 1 ||
    maxBytes > 1500000 ||
    !Number.isSafeInteger(maxDocuments) ||
    maxDocuments < 1 ||
    maxDocuments > 1024 ||
    !Number.isSafeInteger(maxCacheEntries) ||
    maxCacheEntries < 0 ||
    maxCacheEntries > 256 ||
    !Number.isSafeInteger(cacheTtlMs) ||
    cacheTtlMs < 1 ||
    cacheTtlMs > 3600000 ||
    !Number.isSafeInteger(maxConcurrent) ||
    maxConcurrent < 1 ||
    maxConcurrent > 32 ||
    [connectMs, responseMs, dnsMs].some(
      (n) => !Number.isSafeInteger(n) || n < 1 || n > 30000,
    )
  )
    throw new Error("RESOLVER_CONFIGURATION_INVALID");
  const pinned = createOfflineResolver(documents, { maxBytes, maxDocuments });
  const pinnedIds = new Set(documents.keys());
  // Imports and scoped contexts inside trusted pinned documents must also be pinned.
  for (const doc of documents.values()) {
    const queue = [doc];
    let count = 0;
    while (queue.length) {
      const item = queue.pop();
      if (!item || typeof item !== "object") continue;
      if (++count > 100000) throw new Error("DOCUMENT_TOO_COMPLEX");
      if (
        Object.hasOwn(item, "@import") &&
        (typeof item["@import"] !== "string" || !pinnedIds.has(item["@import"]))
      )
        throw new Error(`CONTEXT_NOT_PINNED: ${item["@import"]}`);
      if (Object.hasOwn(item, "@context")) {
        const contexts = Array.isArray(item["@context"])
          ? item["@context"]
          : [item["@context"]];
        const missing = contexts.find(
          (value) => typeof value === "string" && !pinnedIds.has(value),
        );
        if (missing) throw new Error(`CONTEXT_NOT_PINNED: ${missing}`);
      }
      for (const child of Object.values(item)) queue.push(child);
    }
  }
  const urls = new Set(allowedUrls),
    origins = new Set(allowedOrigins);
  if (urls.size > maxDocuments || origins.size > maxDocuments)
    throw new Error("RESOLVER_CAPACITY");
  const { createTransport } = await import("./https-transport.mjs");
  const fetch = createTransport(
    {
      allowedUrls: urls,
      allowedOrigins: origins,
      maxBytes,
      connectMs,
      responseMs,
      dnsMs,
      maxConcurrent,
      ca,
      signal,
    },
    dependencies,
  );
  const cache = new Map();
  // The JSON-LD loader does not report the purpose of each request. Inspect all untrusted
  // inputs and documents before processing to ensure that context URLs remain pinned.
  function assertContexts(value) {
    const queue = [value];
    let count = 0;
    while (queue.length) {
      const item = queue.pop();
      if (!item || typeof item !== "object") continue;
      if (++count > 100000) throw new Error("DOCUMENT_TOO_COMPLEX");
      if (Object.hasOwn(item, "@context")) {
        const contexts = Array.isArray(item["@context"])
          ? item["@context"]
          : [item["@context"]];
        if (contexts.some((id) => typeof id !== "string" || !pinnedIds.has(id)))
          throw new Error("CONTEXT_NOT_PINNED");
      }
      for (const [key, child] of Object.entries(item))
        if (key !== "@context") queue.push(child);
    }
  }
  const loader = async (id) => {
    if (pinnedIds.has(id)) return pinned(id);
    if (typeof id === "string" && id.includes("#")) {
      if (Buffer.byteLength(id) > 2048 || /[\u0000-\u0020\u007f\\]/.test(id))
        throw new Error("RESOLVER_URL_INVALID");
      let parsed;
      try {
        parsed = new URL(id);
      } catch {
        throw new Error("RESOLVER_URL_INVALID");
      }
      const fragment = parsed.hash.slice(1);
      if (
        !fragment ||
        parsed.href !== id ||
        !/^(?:[A-Za-z0-9._~!$&'()*+,;=:@/?-]|%[0-9a-fA-F]{2})+$/.test(fragment)
      )
        throw new Error("RESOLVER_URL_INVALID");
      parsed.hash = "";
      const base = parsed.href;
      // The fragment is only an identifier; it is never sent to the transport.
      const { authorizeHttpsUrl } = await import("./network-policy.mjs");
      authorizeHttpsUrl(base, urls, origins);
      if (pinnedIds.has(base)) throw new Error("RESOLUTION_DENIED");
      const controller = (await loader(base)).document;
      if (controller.id !== base) throw new Error("CONTROLLER_INVALID");
      const candidates = [
        controller.verificationMethod,
        controller.assertionMethod,
      ]
        .filter(Array.isArray)
        .flat()
        .filter(
          (entry) =>
            entry &&
            typeof entry === "object" &&
            !Array.isArray(entry) &&
            entry.id === id,
        );
      if (candidates.length !== 1)
        throw new Error("VERIFICATION_METHOD_INVALID");
      const { validatePublicMethod, validateController } =
        await import("./key-history.mjs");
      const method = await validatePublicMethod(base, candidates[0]);
      await validateController(base, controller, method);
      return { documentUrl: id, contextUrl: null, document: method };
    }
    // Authorization is checked even for cached data.
    const { authorizeHttpsUrl } = await import("./network-policy.mjs");
    authorizeHttpsUrl(id, urls, origins);
    const item = cache.get(id);
    if (item && Date.now() < item.expires)
      return {
        documentUrl: id,
        contextUrl: null,
        document: JSON.parse(item.json),
      };
    if (item) cache.delete(id);
    const bytes = await fetch(id);
    let document;
    try {
      document = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(bytes),
      );
    } catch {
      throw new Error("DOCUMENT_JSON_INVALID");
    }
    if (!document || typeof document !== "object" || Array.isArray(document))
      throw new Error("DOCUMENT_JSON_INVALID");
    assertContexts(document);
    if (maxCacheEntries) {
      cache.delete(id);
      while (cache.size >= maxCacheEntries)
        cache.delete(cache.keys().next().value);
      cache.set(id, {
        json: JSON.stringify(document),
        expires: Date.now() + cacheTtlMs,
      });
    }
    return { documentUrl: id, contextUrl: null, document };
  };
  Object.defineProperties(loader, {
    assertContexts: { value: assertContexts },
    requiresRollbackProtection: { value: true },
  });
  return loader;
}
