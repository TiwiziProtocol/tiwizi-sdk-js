import { Ajv2020 } from "ajv/dist/2020.js";
import { fullFormats } from "ajv-formats/dist/formats.js";
import type { ValidationIssue } from "./index.js";
import { isRfc3339DateTime } from "./index.js";
import { isRfc3986Uri } from "./uri.js";
/**
 * The one Ajv configuration used to validate Tiwizi credentials. The official JSON Schema Test Suite
 * adapter (`conformance/official/run-json-schema.mjs`) builds its instances with this function so that
 * the recorded results describe the configuration that is actually shipped.
 */
export function createProfileAjv(): Ajv2020 {
  const ajv = new Ajv2020({ allErrors: true, strict: false });
  for (const [name, format] of Object.entries(fullFormats))
    ajv.addFormat(name, format);
  // Library `uri` check AND strict RFC 3986 syntax: narrows to what the specification's "URI" means.
  const libraryUri = fullFormats.uri as (value: string) => boolean;
  ajv.addFormat("uri", {
    type: "string",
    validate: (value: string) => libraryUri(value) && isRfc3986Uri(value),
  });
  // The library's date-time check is a regular expression that accepts offsets without a colon, hour 24 and
  // minute 60, and parses seconds as a float (rejecting 59.999999999999999). Use the exact RFC 3339 grammar.
  ajv.addFormat("date-time", {
    type: "string",
    validate: (value: string) => isRfc3339DateTime(value),
  });
  return ajv;
}
/** Compile a caller-supplied, locally pinned profile schema. No remote schemas are loaded. */
export function createShapeValidator(
  schema: object,
): (document: unknown) => ValidationIssue[] {
  const ajv = createProfileAjv();
  const check = ajv.compile(schema);
  return (document) =>
    check(document)
      ? []
      : (check.errors ?? []).map((error) => ({
          code: "SCHEMA_INVALID",
          message: `${error.instancePath || "/"} ${error.message ?? "invalid"}`,
        }));
}
