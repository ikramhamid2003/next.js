/**
 * Input validation and normalisation for the check endpoint.
 *
 * Turns whatever the user typed into either a validated domain name or a
 * validated public IPv4 address — or into a human-readable error message.
 *
 * Exported helpers:
 *   - validateInput(): the main entry point. It trims and lowercases the
 *     input, strips an http(s):// prefix, trailing slashes and a trailing DNS
 *     root dot, rejects paths / queries / fragments / credentials, then
 *     classifies the value as "domain" or "ipv4";
 *   - isValidDomainSyntax() / isValidIpv4Syntax() / isValidIpv6Syntax(): the
 *     per-format syntax checks;
 *   - findReservedIpv4Range(): rejects private, loopback, CGNAT, link-local,
 *     multicast, documentation and other reserved IPv4 ranges, because only
 *     publicly routable addresses can be checked.
 *
 * IPv6 is recognised only so that it can be rejected with a clear
 * "not supported" message instead of a confusing syntax error.
 */

import type { InputType } from "@/types/report";

/**
 * The outcome of validating a user-supplied target.
 *
 * On success it carries the normalised value and the kind of target it is;
 * on failure it carries a message that can be shown to the user as-is.
 */
export type ValidationResult =
  | { ok: true; value: string; type: InputType }
  | { ok: false; error: string };

/**
 * One reserved IPv4 range, pre-computed for a fast bitmask test.
 */
interface ReservedIpv4Range {
  /** The range in CIDR notation, e.g. "10.0.0.0/8". */
  cidr: string;
  /** The network address of the range as an unsigned 32-bit integer. */
  network: number;
  /** The subnet mask as an unsigned 32-bit integer. */
  mask: number;
  /** Human-readable name of the range, e.g. "private (RFC 1918)". */
  label: string;
}

/**
 * Converts a dotted-quad IPv4 address into an unsigned 32-bit integer.
 *
 * The shift arithmetic is done in signed 32-bit space and then coerced back to
 * unsigned with >>> 0, so addresses above 127.255.255.255 stay correct.
 *
 * @param ip A dotted-quad IPv4 address.
 * @returns The address as an unsigned 32-bit integer.
 */
function ipv4ToUint32(ip: string): number {
  /** The four octets of the address as numbers. */
  const octets = ip.split(".").map(Number);
  return (
    ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0
  );
}

/**
 * Builds a reserved-range descriptor from a CIDR block.
 *
 * @param cidr  The block in CIDR notation, e.g. "192.168.0.0/16".
 * @param label Human-readable name for the block.
 * @returns The pre-computed range descriptor.
 */
function makeRange(cidr: string, label: string): ReservedIpv4Range {
  /** The network address part and the prefix-length part of the CIDR block. */
  const [ipPart, prefixStr] = cidr.split("/");
  /** The prefix length, i.e. how many leading bits are fixed. */
  const prefix = Number(prefixStr);
  /** The subnet mask as an unsigned 32-bit integer. */
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  /** The network address of the block as an unsigned 32-bit integer. */
  const network = (ipv4ToUint32(ipPart) & mask) >>> 0;
  return { cidr, network, mask, label };
}

/**
 * The IPv4 ranges that are not publicly routable and therefore cannot be
 * deliverability-checked: private, loopback, CGNAT, link-local, multicast,
 * documentation, benchmarking and broadcast space.
 */
const RESERVED_IPV4_RANGES: ReservedIpv4Range[] = [
  makeRange("0.0.0.0/8", "unspecified / current network"),
  makeRange("10.0.0.0/8", "private (RFC 1918)"),
  makeRange("100.64.0.0/10", "carrier-grade NAT (RFC 6598)"),
  makeRange("127.0.0.0/8", "loopback"),
  makeRange("169.254.0.0/16", "link-local"),
  makeRange("172.16.0.0/12", "private (RFC 1918)"),
  makeRange("192.0.0.0/24", "IETF protocol assignments"),
  makeRange("192.0.2.0/24", "documentation (TEST-NET-1)"),
  makeRange("192.168.0.0/16", "private (RFC 1918)"),
  makeRange("198.18.0.0/15", "benchmarking"),
  makeRange("198.51.100.0/24", "documentation (TEST-NET-2)"),
  makeRange("203.0.113.0/24", "documentation (TEST-NET-3)"),
  makeRange("224.0.0.0/4", "multicast"),
  makeRange("240.0.0.0/4", "reserved / broadcast"),
];

/**
 * Checks that a string is a syntactically valid IPv4 address.
 *
 * Requires exactly four dot-separated octets of 0-255, and rejects octets with
 * leading zeros (which are ambiguous - some resolvers read them as octal).
 *
 * @param candidate The string to check.
 * @returns true when the string is a valid IPv4 address.
 */
export function isValidIpv4Syntax(candidate: string): boolean {
  /** The four dot-separated octets of the candidate address. */
  const parts = candidate.split(".");
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith("0")) return false;
    /** The numeric value of this octet. */
    const num = Number(part);
    return num >= 0 && num <= 255;
  });
}

/**
 * Checks that a string is a syntactically valid IPv6 address.
 *
 * Accepts the bracketed form ("[::1]"), a zone index ("fe80::1%eth0") and the
 * "::" compression form, including a trailing IPv4-mapped part. This exists
 * only so IPv6 input can be rejected with a clear message.
 *
 * @param raw The string to check.
 * @returns true when the string is a valid IPv6 address.
 */
export function isValidIpv6Syntax(raw: string): boolean {
  /** The address with any surrounding brackets removed. */
  const candidate =
    raw.startsWith("[") && raw.endsWith("]") ? raw.slice(1, -1) : raw;
  /** Position of the zone index ("%eth0"), or -1 when there is none. */
  const zoneIndex = candidate.indexOf("%");
  /** The address itself, without the zone index. */
  const addr = zoneIndex >= 0 ? candidate.slice(0, zoneIndex) : candidate;

  if (!addr.includes(":")) return false;
  if (/[^0-9a-f:.]/i.test(addr)) return false;

  /** Every "::" occurrence in the address; more than one is invalid. */
  const doubleColonMatches = addr.match(/::/g);
  if (doubleColonMatches && doubleColonMatches.length > 1) return false;

  /** The two halves of the address when "::" compression is used. */
  const halves = addr.split("::");
  /** Whether the address uses the "::" shorthand. */
  const hasCompression = halves.length === 2;

  /**
   * Counts the 16-bit groups in one half of an address.
   *
   * @param segment          The half to count (text before or after "::").
   * @param allowTrailingIpv4 Whether a trailing dotted-quad part is permitted.
   * @returns The number of groups, or -1 when the segment is malformed.
   */
  const parseGroups = (segment: string, allowTrailingIpv4: boolean): number => {
    if (segment === "") return 0;
    /** The colon-separated groups of this segment. */
    const parts = segment.split(":");
    /** Running total of 16-bit groups counted so far. */
    let count = 0;
    for (let i = 0; i < parts.length; i++) {
      /** The group currently being examined. */
      const part = parts[i];
      if (allowTrailingIpv4 && i === parts.length - 1 && part.includes(".")) {
        if (!isValidIpv4Syntax(part)) return -1;
        count += 2;
      } else if (/^[0-9a-f]{1,4}$/i.test(part)) {
        count += 1;
      } else {
        return -1;
      }
    }
    return count;
  };

  if (hasCompression) {
    /** Number of groups in the half before the "::". */
    const leftCount = parseGroups(halves[0], false);
    /** Number of groups in the half after the "::". */
    const rightCount = parseGroups(halves[1], true);
    if (leftCount < 0 || rightCount < 0) return false;
    return leftCount + rightCount < 8;
  }

  /** Number of groups in an address written without compression. */
  const totalCount = parseGroups(addr, true);
  return totalCount === 8;
}

/**
 * Finds the reserved range an IPv4 address belongs to.
 *
 * @param ip A dotted-quad IPv4 address.
 * @returns The matching range descriptor, or null when the address is public.
 */
export function findReservedIpv4Range(ip: string): ReservedIpv4Range | null {
  /** The address as an unsigned 32-bit integer, for the range test. */
  const ipNum = ipv4ToUint32(ip);
  for (const range of RESERVED_IPV4_RANGES) {
    if (((ipNum & range.mask) >>> 0) === range.network) {
      return range;
    }
  }
  return null;
}

/** A single DNS label: 1-63 characters, alphanumeric with inner hyphens only. */
const DOMAIN_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** A normal top-level domain: 2-63 lowercase letters. */
const ALPHA_TLD_REGEX = /^[a-z]{2,63}$/;
/** An internationalised top-level domain in punycode form ("xn--..."). */
const PUNYCODE_TLD_REGEX = /^xn--[a-z0-9-]{2,59}$/;

/**
 * Checks that a string is a syntactically valid fully qualified domain name.
 *
 * Requires at least two labels, each matching the label rules, and a top-level
 * domain that is either alphabetic or punycode.
 *
 * @param candidate The string to check.
 * @returns true when the string is a valid domain name.
 */
export function isValidDomainSyntax(candidate: string): boolean {
  if (candidate.length < 1 || candidate.length > 253) return false;
  /** The dot-separated labels of the domain. */
  const labels = candidate.split(".");
  if (labels.length < 2) return false;

  /** Every label has to match the label rules. */
  for (const label of labels) {
    if (!DOMAIN_LABEL_REGEX.test(label)) return false;
  }

  /** The last label, i.e. the top-level domain. */
  const tld = labels[labels.length - 1];
  return ALPHA_TLD_REGEX.test(tld) || PUNYCODE_TLD_REGEX.test(tld);
}

/**
 * Validates and normalises the target the user typed in.
 *
 * Normalisation: trims and lowercases, strips an http(s):// prefix, strips
 * trailing slashes and a single trailing DNS root dot. Rejection: paths,
 * queries, fragments, credentials, whitespace, IPv6 addresses, malformed
 * domains, malformed IPv4 and every reserved IPv4 range.
 *
 * @param rawInput The raw value taken from the request body.
 * @returns The normalised target and its kind, or a user-facing error message.
 */
export function validateInput(rawInput: unknown): ValidationResult {
  if (typeof rawInput !== "string") {
    return {
      ok: false,
      error: "Please enter a domain name or a public IPv4 address.",
    };
  }

  /** The input after trimming, lower-casing and stripping noise. */
  let normalized = rawInput.trim().toLowerCase();
  if (!normalized) {
    return {
      ok: false,
      error: "Please enter a domain name or a public IPv4 address.",
    };
  }

  // Strip accidental http:// or https:// prefix
  normalized = normalized.replace(/^https?:\/\//, "");

  // Strip trailing slash(es) only when there is no path segment
  normalized = normalized.replace(/\/+$/, "");

  if (
    normalized.includes("/") ||
    normalized.includes("?") ||
    normalized.includes("#") ||
    normalized.includes("@")
  ) {
    return {
      ok: false,
      error:
        "Please enter only a domain name or IPv4 address (without paths, queries, or credentials).",
    };
  }

  if (/\s/.test(normalized)) {
    return {
      ok: false,
      error: "Input must not contain spaces. Enter a valid domain or public IPv4 address.",
    };
  }

  // Strip a single trailing DNS root dot (e.g., example.com.)
  if (normalized.endsWith(".") && !normalized.endsWith("..")) {
    normalized = normalized.slice(0, -1);
  }

  if (!normalized) {
    return {
      ok: false,
      error: "Please enter a domain name or a public IPv4 address.",
    };
  }

  // Check IPv6 first (including bracketed notation like [::1])
  if (normalized.includes(":")) {
    if (isValidIpv6Syntax(normalized)) {
      return {
        ok: false,
        error:
          "IPv6 addresses are not supported. Please enter a public IPv4 address or a domain.",
      };
    }

    return {
      ok: false,
      error:
        "Invalid input. Remove port numbers or enter a valid domain name or public IPv4 address.",
    };
  }

  // Detect dotted-numeric inputs as IPv4 candidates before domain validation
  if (/^\d+(?:\.\d+)*$/.test(normalized)) {
    if (!isValidIpv4Syntax(normalized)) {
      return {
        ok: false,
        error:
          "Invalid IPv4 address. Enter four octets from 0 to 255 without leading zeros (e.g., 8.8.8.8).",
      };
    }

    /** The reserved range this address belongs to, when it is not public. */
    const reserved = findReservedIpv4Range(normalized);
    if (reserved) {
      return {
        ok: false,
        error: `${normalized} is a ${reserved.label} IPv4 address (${reserved.cidr}). Only public IPv4 addresses are supported.`,
      };
    }

    return { ok: true, value: normalized, type: "ipv4" };
  }

  if (isValidDomainSyntax(normalized)) {
    return { ok: true, value: normalized, type: "domain" };
  }

  return {
    ok: false,
    error:
      "Invalid domain name or IPv4 address. Enter a valid FQDN (e.g., example.com) or public IPv4 address.",
  };
}
