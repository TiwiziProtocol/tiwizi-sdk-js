import { DatabaseSync } from "node:sqlite";
import { createHash } from "node:crypto";

const digest = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** Reference publication endpoint. All writers must use atomic compare-and-swap. */
export class SqliteStatusPublisher {
  #db;
  constructor(path) {
    this.#db = new DatabaseSync(path);
    this.#db.exec(`PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS published_lists(id TEXT PRIMARY KEY, digest TEXT NOT NULL, document TEXT NOT NULL);`);
  }
  close() {
    this.#db.close();
  }
  async read(id) {
    const row = this.#db
      .prepare("SELECT document FROM published_lists WHERE id=?")
      .get(id);
    return row ? JSON.parse(row.document) : null;
  }
  async compareAndSwap(id, expectedDigest, document) {
    if (document?.id !== id) throw new Error("PUBLICATION_ID_MISMATCH");
    const bytes = JSON.stringify(document);
    const next = digest(bytes);
    this.#db.exec("BEGIN IMMEDIATE");
    try {
      const prior = this.#db
        .prepare("SELECT digest FROM published_lists WHERE id=?")
        .get(id);
      if (prior?.digest !== next) {
        if ((prior?.digest ?? null) !== expectedDigest)
          throw new Error("PUBLICATION_CONFLICT");
        this.#db
          .prepare(
            "INSERT INTO published_lists(id,digest,document) VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET digest=excluded.digest,document=excluded.document",
          )
          .run(id, next, bytes);
      }
      this.#db.exec("COMMIT");
    } catch (error) {
      this.#db.exec("ROLLBACK");
      throw error;
    }
  }
}
