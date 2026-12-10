/** Offline-only resolver: all documents are supplied by the operator, never by the credential. */
export function createOfflineResolver(
  documents,
  { maxBytes = 262144, maxDocuments = 64 } = {},
) {
  if (!(documents instanceof Map) || documents.size > maxDocuments)
    throw new Error("RESOLVER_CAPACITY");
  const pinned = new Map();
  for (const [id, doc] of documents) {
    if (typeof id !== "string" || Buffer.byteLength(id) > 2048)
      throw new Error("RESOLVER_ID_INVALID");
    const serialized = JSON.stringify(doc);
    if (
      typeof serialized !== "string" ||
      Buffer.byteLength(serialized) > maxBytes
    )
      throw new Error("RESOLVER_DOCUMENT_TOO_LARGE");
    pinned.set(id, serialized);
  }
  return async (id) => {
    if (typeof id !== "string" || !pinned.has(id))
      throw new Error("RESOLUTION_DENIED");
    return {
      documentUrl: id,
      contextUrl: null,
      document: JSON.parse(pinned.get(id)),
    };
  };
}

/** Network access is disabled unless trusted configuration explicitly enables it. */
export async function createHttpsResolver(options, dependencies) {
  const { createHttpsResolverInternal } =
    await import("./resolver-internal.mjs");
  return createHttpsResolverInternal(options, dependencies);
}
