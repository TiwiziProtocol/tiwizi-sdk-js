// Strict RFC 3986 absolute-URI syntax check (scheme ":" hier-part [ "?" query ] [ "#" fragment ]),
// written from the ABNF in RFC 3986 appendix A. It exists because the `uri` format checker of the
// JSON Schema library accepts some syntactically invalid URIs (for example a non-numeric port or an
// unbracketed IPv6 host). Used in addition to, never instead of, the library check, so it can only
// narrow what is accepted to what RFC 3986 allows. It performs no normalisation and no network access.
const UNRESERVED = "A-Za-z0-9\\-._~";
const SUB_DELIMS = "!$&'()*+,;=";
const PCT = "%[0-9A-Fa-f]{2}";
const PCHAR = `(?:[${UNRESERVED}${SUB_DELIMS}:@]|${PCT})`;
const SCHEME_AND_REST =
  /^([A-Za-z][A-Za-z0-9+.\-]*):([^?#]*)(?:\?([^#]*))?(?:#([\s\S]*))?$/;
const PATH = new RegExp(
  `^(?:/(?:${PCHAR}+(?:/${PCHAR}*)*)?|${PCHAR}+(?:/${PCHAR}*)*)?$`,
);
const PATH_ABEMPTY = new RegExp(`^(?:/${PCHAR}*)*$`);
const QUERY_OR_FRAGMENT = new RegExp(`^(?:${PCHAR}|[/?])*$`);
const USERINFO = new RegExp(`^(?:[${UNRESERVED}${SUB_DELIMS}:]|${PCT})*$`);
const REG_NAME = new RegExp(`^(?:[${UNRESERVED}${SUB_DELIMS}]|${PCT})*$`);
const IPV_FUTURE = new RegExp(
  `^[Vv][0-9A-Fa-f]+\\.[${UNRESERVED}${SUB_DELIMS}:]+$`,
);
const DEC_OCTET = /^(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9][0-9]|[0-9])$/;
const H16 = /^[0-9A-Fa-f]{1,4}$/;

function isIPv4(value: string): boolean {
  const parts = value.split(".");
  return parts.length === 4 && parts.every((p) => DEC_OCTET.test(p));
}

function isIPv6(value: string): boolean {
  let groupsNeeded = 8;
  let text = value;
  const lastColon = text.lastIndexOf(":");
  if (text.includes(".")) {
    if (!isIPv4(text.slice(lastColon + 1))) return false;
    text = `${text.slice(0, lastColon + 1)}0:0`;
    groupsNeeded = 8;
  }
  const halves = text.split("::");
  if (halves.length > 2) return false;
  const groups = (part: string) => (part === "" ? [] : part.split(":"));
  const head = groups(halves[0] ?? "");
  const tail = halves.length === 2 ? groups(halves[1] ?? "") : [];
  if (![...head, ...tail].every((g) => H16.test(g))) return false;
  return halves.length === 2
    ? head.length + tail.length <= groupsNeeded - 1
    : head.length === groupsNeeded;
}

function isAuthority(authority: string): boolean {
  let rest = authority;
  const at = rest.indexOf("@");
  if (at !== -1) {
    if (!USERINFO.test(rest.slice(0, at))) return false;
    rest = rest.slice(at + 1);
  }
  let host: string;
  let port: string | undefined;
  if (rest.startsWith("[")) {
    const close = rest.indexOf("]");
    if (close === -1) return false;
    const literal = rest.slice(1, close);
    if (!(isIPv6(literal) || IPV_FUTURE.test(literal))) return false;
    const after = rest.slice(close + 1);
    if (after !== "" && !after.startsWith(":")) return false;
    host = literal;
    port = after === "" ? undefined : after.slice(1);
  } else {
    const colon = rest.indexOf(":");
    host = colon === -1 ? rest : rest.slice(0, colon);
    port = colon === -1 ? undefined : rest.slice(colon + 1);
    if (!REG_NAME.test(host)) return false;
  }
  return host !== undefined && (port === undefined || /^[0-9]*$/.test(port));
}

export function isRfc3986Uri(value: unknown): boolean {
  if (typeof value !== "string") return false;
  const match = SCHEME_AND_REST.exec(value);
  if (!match) return false;
  const hierPart = match[2] ?? "";
  const query = match[3];
  const fragment = match[4];
  if (hierPart.startsWith("//")) {
    const slash = hierPart.indexOf("/", 2);
    const authority =
      slash === -1 ? hierPart.slice(2) : hierPart.slice(2, slash);
    const path = slash === -1 ? "" : hierPart.slice(slash);
    if (!isAuthority(authority) || !PATH_ABEMPTY.test(path)) return false;
  } else if (!PATH.test(hierPart)) return false;
  return (
    (query === undefined || QUERY_OR_FRAGMENT.test(query)) &&
    (fragment === undefined || QUERY_OR_FRAGMENT.test(fragment))
  );
}
