import { BlockList, isIP } from "node:net";

// Conservative IANA special-use exclusions. Treat IPv4-mapped IPv6 as denied.
const v4 = new BlockList();
for (const [address, prefix] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.88.99.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 4],
  ["240.0.0.0", 4],
])
  v4.addSubnet(address, prefix, "ipv4");
const globalV6 = new BlockList();
globalV6.addSubnet("2000::", 3, "ipv6");
const v6Denied = new BlockList();
for (const [address, prefix] of [
  ["2001::", 23],
  ["2001:db8::", 32],
  ["2002::", 16],
  ["3fff::", 20],
])
  v6Denied.addSubnet(address, prefix, "ipv6");

/** Strict public-unicast check: non-IP, mapped, special and ambiguous inputs fail closed. */
export function isPublicAddress(address) {
  if (typeof address !== "string" || address.includes("%")) return false;
  const family = isIP(address);
  if (family === 4) return !v4.check(address, "ipv4");
  if (family === 6)
    return globalV6.check(address, "ipv6") && !v6Denied.check(address, "ipv6");
  return false;
}

/** Authorize exact operator-configured HTTPS document URLs and origins. */
export function authorizeHttpsUrl(input, allowedUrls, allowedOrigins) {
  if (
    typeof input !== "string" ||
    Buffer.byteLength(input) > 2048 ||
    /[\u0000-\u0020\u007f\\]/.test(input)
  )
    throw new Error("RESOLVER_URL_INVALID");
  let url;
  try {
    url = new URL(input);
  } catch {
    throw new Error("RESOLVER_URL_INVALID");
  }
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.port ||
    url.hash ||
    url.href !== input ||
    isIP(url.hostname.replace(/^\[|\]$/g, "")) ||
    !allowedUrls.has(input) ||
    !allowedOrigins.has(url.origin)
  )
    throw new Error("RESOLUTION_DENIED");
  return url;
}

/** Reject mixed DNS responses, and pin only validated address/family pairs. */
export function validateDnsAnswers(answers) {
  if (!Array.isArray(answers) || answers.length === 0 || answers.length > 32)
    throw new Error("DNS_INVALID");
  for (const answer of answers) {
    if (
      !answer ||
      !isPublicAddress(answer.address) ||
      isIP(answer.address) !== answer.family
    )
      throw new Error("DNS_ADDRESS_DENIED");
  }
  return answers.map(({ address, family }) => ({ address, family }));
}
