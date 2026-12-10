import { DatabaseSync } from "node:sqlite";

/** SQLite reference. Treat this file as trusted state; restore from backup may permit rollback. */
export class SqliteStatusStore {
  #db;
  constructor(path, { maxEntries = 1000, maxDocumentBytes = 1_500_000 } = {}) {
    if (
      !Number.isSafeInteger(maxEntries) ||
      maxEntries < 1 ||
      !Number.isSafeInteger(maxDocumentBytes) ||
      maxDocumentBytes < 1
    )
      throw new Error("INVALID_CACHE_LIMIT");
    this.maxEntries = maxEntries;
    this.maxDocumentBytes = maxDocumentBytes;
    this.#db = new DatabaseSync(path);
    this.#db.exec(`PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS observations (id TEXT PRIMARY KEY, valid_from INTEGER NOT NULL, digest TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS status_cache (id TEXT PRIMARY KEY REFERENCES observations(id), document TEXT NOT NULL, expires_at INTEGER NOT NULL, accessed_at INTEGER NOT NULL);`);
  }
  close() {
    this.#db.close();
  }
  async observe(id, { validFrom, digest, document, expiresAt }) {
    if (
      typeof id !== "string" ||
      !id ||
      Buffer.byteLength(id) > 2048 ||
      !Number.isSafeInteger(validFrom) ||
      !/^[a-f0-9]{64}$/.test(digest)
    )
      throw new Error("INVALID_OBSERVATION");
    const json = document === undefined ? null : JSON.stringify(document);
    if (
      json !== null &&
      (typeof json !== "string" ||
        Buffer.byteLength(json) > this.maxDocumentBytes ||
        !Number.isSafeInteger(expiresAt))
    )
      throw new Error("INVALID_CACHE_DOCUMENT");
    this.#db.exec("BEGIN IMMEDIATE");
    try {
      const prior = this.#db
        .prepare("SELECT valid_from,digest FROM observations WHERE id=?")
        .get(id);
      if (
        prior &&
        (validFrom < prior.valid_from ||
          (validFrom === prior.valid_from && digest !== prior.digest))
      ) {
        this.#db.exec("ROLLBACK");
        return false;
      }
      this.#db
        .prepare(
          "INSERT INTO observations(id,valid_from,digest) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET valid_from=excluded.valid_from,digest=excluded.digest",
        )
        .run(id, validFrom, digest);
      if (json !== null) {
        this.#db
          .prepare(
            "INSERT INTO status_cache(id,document,expires_at,accessed_at) VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET document=excluded.document,expires_at=excluded.expires_at,accessed_at=excluded.accessed_at",
          )
          .run(id, json, expiresAt, Date.now());
        this.#db
          .prepare(
            "DELETE FROM status_cache WHERE id IN (SELECT id FROM status_cache ORDER BY accessed_at DESC,id DESC LIMIT -1 OFFSET ?)",
          )
          .run(this.maxEntries);
      }
      this.#db.exec("COMMIT");
      return true;
    } catch (error) {
      this.#db.exec("ROLLBACK");
      throw error;
    }
  }
  /** Whether these exact bytes were previously accepted by the durable observer. */
  hasObserved(id, digest) {
    return !!this.#db
      .prepare("SELECT id FROM observations WHERE id=? AND digest=?")
      .get(id, digest);
  }
  /** Returns only an unexpired candidate; caller must reverify its signature and policy. */
  getCached(id, now = Date.now()) {
    if (!Number.isSafeInteger(now)) throw new Error("INVALID_TIME");
    const row = this.#db
      .prepare("SELECT document,expires_at FROM status_cache WHERE id=?")
      .get(id);
    if (!row || now >= row.expires_at) return undefined;
    return JSON.parse(row.document);
  }
}
