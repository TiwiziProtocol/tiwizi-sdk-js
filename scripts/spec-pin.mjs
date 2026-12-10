// Verifies (and, with --write, records) the vendored copy of the frozen specification artifacts.
//   node scripts/spec-pin.mjs           # check: every pinned file matches its recorded SHA-256
//   node scripts/spec-pin.mjs --write --commit <tiwizi-spec commit>
//   node scripts/spec-pin.mjs --against <path to a tiwizi-spec checkout at the pinned commit>
// The SDK's tests and examples read the JSON-LD context and the JSON Schema from spec/v0.1. They are
// copied byte-for-byte from TiwiziProtocol/tiwizi-spec at the pinned commit; they are never edited here.
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const pinPath = join(root, "spec/SPEC_PIN.json");
const FILES = [
  "v0.1/contexts/contribution.jsonld",
  "v0.1/schemas/credential.schema.json",
];
const sha256 = (buf) => createHash("sha256").update(buf).digest("hex");
const arg = (n) => {
  const i = process.argv.indexOf(n);
  return i > 0 ? process.argv[i + 1] : undefined;
};

if (process.argv.includes("--write")) {
  const commit = arg("--commit");
  if (!/^[0-9a-f]{40}$/.test(commit ?? ""))
    throw new Error("--commit <40-hex sha> required");
  const pin = {
    repository: "TiwiziProtocol/tiwizi-spec",
    commit,
    files: Object.fromEntries(
      FILES.map((f) => [f, sha256(readFileSync(join(root, "spec", f)))]),
    ),
  };
  writeFileSync(pinPath, JSON.stringify(pin, null, 2) + "\n");
  console.log(`spec pin written for ${commit}`);
  process.exit(0);
}

const pin = JSON.parse(readFileSync(pinPath, "utf8"));
const against = arg("--against");
let failures = 0;
for (const f of FILES) {
  const local = sha256(readFileSync(join(root, "spec", f)));
  if (local !== pin.files[f]) {
    console.error(
      `MISMATCH vendored spec/${f}: ${local} != pinned ${pin.files[f]}`,
    );
    failures++;
  }
  if (against) {
    const upstream = sha256(readFileSync(join(against, f)));
    if (upstream !== pin.files[f]) {
      console.error(
        `MISMATCH upstream ${f}: ${upstream} != pinned ${pin.files[f]}`,
      );
      failures++;
    }
  }
}
if (failures) process.exit(1);
console.log(
  `spec pin OK: ${FILES.length} files match ${pin.repository}@${pin.commit.slice(0, 12)}${against ? " (and the upstream checkout)" : ""}`,
);
