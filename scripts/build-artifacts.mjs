// Builds the verified package artifacts that downstream repositories (tiwizi-cli, tiwizi-server,
// tiwizi-conformance) consume instead of an npm registry.
//   npm run build && node scripts/build-artifacts.mjs --out <dir> [--allow-dirty]
//   node scripts/build-artifacts.mjs --verify <dir with tarballs + PROVENANCE.json>
// Output: one `npm pack` tarball per package plus PROVENANCE.json recording the source commit, the
// toolchain, each tarball's SHA-256 and npm integrity (what lockfiles pin), and a CONTENT digest: the
// sorted list of every file path and its SHA-256 inside the tarball. gzip bytes can differ between
// Node/zlib builds, so reproducibility is checked on content (--verify rebuilds nothing; it compares a
// fresh build directory's content digests with a recorded PROVENANCE.json).
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const PACKAGES = ["core", "issuer", "verifier", "sdk"];
const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const arg = (n) => {
  const i = process.argv.indexOf(n);
  return i > 0 ? process.argv[i + 1] : undefined;
};
const run = (cmd, args, opts = {}) =>
  execFileSync(cmd, args, { cwd: root, encoding: "utf8", ...opts }).trim();

/** Lists every regular file in a .tgz with its SHA-256 (ustar parsing, no dependencies). */
export function tarContents(tgz) {
  const tar = gunzipSync(tgz);
  const files = [];
  let off = 0;
  let longName = null;
  while (off + 512 <= tar.length) {
    const header = tar.subarray(off, off + 512);
    if (header.every((b) => b === 0)) break;
    const str = (a, b) =>
      header.subarray(a, b).toString("utf8").replace(/\0.*$/s, "");
    let name = str(0, 100);
    const prefix = str(345, 500);
    if (prefix) name = `${prefix}/${name}`;
    const size = parseInt(str(124, 136).trim() || "0", 8);
    const type = String.fromCharCode(header[156] || 48);
    const body = tar.subarray(off + 512, off + 512 + size);
    if (type === "L") longName = body.toString("utf8").replace(/\0.*$/s, "");
    else {
      if (longName) ((name = longName), (longName = null));
      if (type === "0" || type === "\0")
        files.push([name, createHash("sha256").update(body).digest("hex")]);
    }
    off += 512 + Math.ceil(size / 512) * 512;
  }
  return files.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
}

export function describe(dir, file) {
  const bytes = readFileSync(join(dir, file));
  const contents = tarContents(bytes);
  return {
    file,
    sha256: createHash("sha256").update(bytes).digest("hex"),
    integrity: `sha512-${createHash("sha512").update(bytes).digest("base64")}`,
    contentDigest: createHash("sha256")
      .update(JSON.stringify(contents))
      .digest("hex"),
    files: contents.length,
  };
}

const verifyDir = arg("--verify");
if (verifyDir) {
  const recorded = JSON.parse(
    readFileSync(join(verifyDir, "PROVENANCE.json"), "utf8"),
  );
  const fresh = resolve(arg("--fresh") ?? join(root, ".artifacts-verify"));
  let bad = 0;
  for (const a of recorded.artifacts) {
    const vendored = describe(verifyDir, a.file);
    if (vendored.sha256 !== a.sha256 || vendored.integrity !== a.integrity) {
      console.error(`${a.file}: vendored bytes do not match PROVENANCE.json`);
      bad++;
    }
    if (arg("--fresh")) {
      const rebuilt = describe(fresh, a.file);
      if (rebuilt.contentDigest !== a.contentDigest) {
        console.error(
          `${a.file}: rebuilt content differs (${rebuilt.contentDigest} != ${a.contentDigest})`,
        );
        bad++;
      } else
        console.log(
          `${a.file}: content reproduced from ${recorded.source.repository}@${recorded.source.commit.slice(0, 12)}${rebuilt.sha256 === a.sha256 ? " (byte-identical tarball)" : " (gzip bytes differ, content identical)"}`,
        );
    }
  }
  if (bad) process.exit(1);
  console.log(
    `artifacts OK: ${recorded.artifacts.length} tarballs match PROVENANCE.json`,
  );
  process.exit(0);
}

const out = resolve(arg("--out") ?? join(root, "artifacts"));
const dirty = run("git", ["status", "--porcelain", "--untracked-files=no"]);
if (dirty && !process.argv.includes("--allow-dirty"))
  throw new Error(
    `Refusing to build artifacts from a modified tree:\n${dirty}`,
  );
mkdirSync(out, { recursive: true });
for (const p of PACKAGES)
  run("npm", [
    "pack",
    `--workspace=@volunteer-protocol/${p}`,
    `--pack-destination=${out}`,
    "--silent",
  ]);
const files = readdirSync(out)
  .filter((f) => f.endsWith(".tgz"))
  .sort();
const provenance = {
  source: {
    repository: "TiwiziProtocol/tiwizi-sdk-js",
    commit: run("git", ["rev-parse", "HEAD"]),
    tree: run("git", ["rev-parse", "HEAD^{tree}"]),
    modified: Boolean(dirty),
  },
  toolchain: { node: process.version, npm: run("npm", ["--version"]) },
  build:
    "npm ci --ignore-scripts && npm run build && node scripts/build-artifacts.mjs",
  artifacts: files.map((f) => describe(out, f)),
};
writeFileSync(
  join(out, "PROVENANCE.json"),
  JSON.stringify(provenance, null, 2) + "\n",
);
console.log(`${files.length} artifacts and PROVENANCE.json written to ${out}`);
