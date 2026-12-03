import type { InputType } from "@/types/report";

export type ValidationResult =
  | { ok: true; value: string; type: InputType }
  | { ok: false; error: string };

interface ReservedIpv4Range {
  cidr: string;
  network: number;
  mask: number;
  label: string;
}

function ipv4ToUint32(ip: string): number {
  const octets = ip.split(".").map(Number);
  return (
    ((octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0
  );
}

function makeRange(cidr: string, label: string): ReservedIpv4Range {
  const [ipPart, prefixStr] = cidr.split("/");
  const prefix = Number(prefixStr);
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (ipv4ToUint32(ipPart) & mask) >>> 0;
  return { cidr, network, mask, label };
}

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

export function isValidIpv4Syntax(candidate: string): boolean {
  const parts = candidate.split(".");
  if (parts.length !== 4) return false;
  return parts.every((part) => {
    if (!/^\d{1,3}$/.test(part)) return false;
    if (part.length > 1 && part.startsWith("0")) return false;
    const num = Number(part);
    return num >= 0 && num <= 255;
  });
}

export function isValidIpv6Syntax(raw: string): boolean {
  const candidate =
    raw.startsWith("[") && raw.endsWith("]") ? raw.slice(1, -1) : raw;
  const zoneIndex = candidate.indexOf("%");
  const addr = zoneIndex >= 0 ? candidate.slice(0, zoneIndex) : candidate;

  if (!addr.includes(":")) return false;
  if (/[^0-9a-f:.]/i.test(addr)) return false;

  const doubleColonMatches = addr.match(/::/g);
  if (doubleColonMatches && doubleColonMatches.length > 1) return false;

  const halves = addr.split("::");
  const hasCompression = halves.length === 2;

  const parseGroups = (segment: string, allowTrailingIpv4: boolean): number => {
    if (segment === "") return 0;
    const parts = segment.split(":");
    let count = 0;
    for (let i = 0; i < parts.length; i++) {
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
    const leftCount = parseGroups(halves[0], false);
    const rightCount = parseGroups(halves[1], true);
    if (leftCount < 0 || rightCount < 0) return false;
    return leftCount + rightCount < 8;
  }

  const totalCount = parseGroups(addr, true);
  return totalCount === 8;
}

export function findReservedIpv4Range(ip: string): ReservedIpv4Range | null {
  const ipNum = ipv4ToUint32(ip);
  for (const range of RESERVED_IPV4_RANGES) {
    if (((ipNum & range.mask) >>> 0) === range.network) {
      return range;
    }
  }
  return null;
}

const DOMAIN_LABEL_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const ALPHA_TLD_REGEX = /^[a-z]{2,63}$/;
const PUNYCODE_TLD_REGEX = /^xn--[a-z0-9-]{2,59}$/;

export function isValidDomainSyntax(candidate: string): boolean {
  if (candidate.length < 1 || candidate.length > 253) return false;
  const labels = candidate.split(".");
  if (labels.length < 2) return false;

  for (const label of labels) {
    if (!DOMAIN_LABEL_REGEX.test(label)) return false;
  }

  const tld = labels[labels.length - 1];
  return ALPHA_TLD_REGEX.test(tld) || PUNYCODE_TLD_REGEX.test(tld);
}

export function validateInput(rawInput: unknown): ValidationResult {
  if (typeof rawInput !== "string") {
    return {
      ok: false,
      error: "Please enter a domain name or a public IPv4 address.",
    };
  }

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
