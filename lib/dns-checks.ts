/**
 * The DNS engine behind every deliverability check.
 *
 * Performs the live lookups and turns the raw DNS answers into the structured
 * results described by types/report.ts:
 *
 *   - MX records plus the IPv4 addresses each mail exchanger resolves to
 *     (checkMx), the SPF TXT record (checkSpf / parseSpfRecords) and the DMARC
 *     record at _dmarc (checkDmarc / parseDmarcRecords);
 *   - DNSBL listings for domains — Spamhaus DBL (checkSpamhausDbl) and SURBL
 *     (checkSurbl) — including a decoder for SURBL's multi-list bitmask
 *     (describeSurblCodes);
 *   - Sender Score reputation and blocklist status for an IP
 *     (checkSenderScoreForIp / classifySenderScoreReputation);
 *   - Reverse DNS with forward confirmation, i.e. FCrDNS (checkReverseDns).
 *
 * It also holds the two decision layers:
 *   - classifyDnsblResponse() maps a DNSBL answer to clean / listed /
 *     could_not_check, keeping provider refusals (127.255.255.x) and blocked
 *     access answers (127.0.0.1) clearly separate from genuine listings;
 *   - generateDomainVerdict() and generateIpVerdict() turn the collected
 *     checks into a single prioritised verdict (blocklists first, then MX,
 *     SPF, DMARC and reputation).
 *
 * runDeliverabilityCheck() is the entry point used by the API route: it runs
 * the checks for a domain or for an IP and assembles the final
 * DeliverabilityReport.
 *
 * Every query is wrapped in withTimeout() so a slow resolver cannot hang the
 * request, and DNSBL answers are cached through lib/dns-cache.ts.
 */

import { Resolver } from "node:dns/promises";
import { resolve4Cached } from "@/lib/dns-cache";
import type {
  CheckResult,
  DeliverabilityReport,
  DmarcCheckResult,
  DmarcPolicy,
  DomainChecksReport,
  IpChecksReport,
  MxCheckResult,
  MxRecordEntry,
  ReverseDnsCheckResult,
  SenderScoreIpResult,
  SpfCheckResult,
  SpfQualifier,
  VerdictResult,
} from "@/types/report";

/**
 * Upper bound for any single DNS query, in milliseconds.
 *
 * A resolver that never answers must not be able to hold the request open, so
 * every lookup is raced against this deadline by withTimeout().
 */
const DNS_QUERY_TIMEOUT_MS = 12000;

/**
 * Error raised when a DNS query exceeds DNS_QUERY_TIMEOUT_MS.
 *
 * Carries the code "ETIMEOUT" so the shared error helpers can report it as a
 * friendly "DNS query timed out" reason instead of a generic failure.
 */
export class DnsTimeoutError extends Error {
  /** Machine-readable error code, recognised by formatDnsFailureReason(). */
  readonly code = "ETIMEOUT";

  /**
   * @param label      Human-readable name of the query that timed out (e.g. "SPF (example.com)").
   * @param timeoutMs  The deadline that was exceeded, in milliseconds.
   */
  constructor(label: string, timeoutMs: number) {
    super(`DNS query timed out after ${timeoutMs}ms (${label})`);
    this.name = "DnsTimeoutError";
  }
}

/**
 * Races a promise against a timeout.
 *
 * The timer is cleared on both success and failure, so a fast answer never
 * leaves a pending timer behind, and the original error is passed through
 * unchanged.
 *
 * @param promise    The DNS query to guard.
 * @param timeoutMs  Deadline in milliseconds.
 * @param label      Description of the query, used in the timeout error message.
 * @returns The promise's resolved value, or a DnsTimeoutError if the deadline passes first.
 */
export function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  label: string
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    /** The timer that rejects the promise if the query is too slow. */
    const timer = setTimeout(() => {
      reject(new DnsTimeoutError(label, timeoutMs));
    }, timeoutMs);

    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

/**
 * Extracts the machine-readable error code from a Node.js system error.
 *
 * Node attaches codes such as "ENOTFOUND", "ESERVFAIL" or "ETIMEOUT" to the
 * error object; anything without a string code returns undefined.
 *
 * @param err The error thrown by a DNS lookup.
 * @returns The error code, or undefined when the error carries none.
 */
function getDnsErrorCode(err: unknown): string | undefined {
  if (err && typeof err === "object" && "code" in err) {
    /** The raw error code, when the error carries one. */
    const code = (err as { code?: unknown }).code;
    if (typeof code === "string") return code;
  }
  return undefined;
}

/**
 * Turns a raw DNS error into a short, human-readable reason for the report.
 *
 * Known codes are mapped to plain wording (timeout, SERVFAIL, refused);
 * anything else falls back to the error message, or a generic sentence.
 *
 * @param err The error thrown by a DNS lookup.
 * @returns A one-line explanation suitable for showing in the UI.
 */
function formatDnsFailureReason(err: unknown): string {
  /** The machine-readable code of the DNS failure. */
  const code = getDnsErrorCode(err);
  if (code === "ETIMEOUT") return "DNS query timed out";
  if (code === "ESERVFAIL") return "DNS server failure (SERVFAIL)";
  if (code === "EREFUSED" || code === "ECONNREFUSED") {
    return "DNS query refused by resolver or provider";
  }
  if (err instanceof Error) return err.message;
  return "Unknown DNS lookup error";
}

/**
 * Detects the "this name does not exist" family of DNS errors.
 *
 * ENOTFOUND and ENODATA both mean the record simply is not published, which
 * for a blocklist query means "not listed" rather than "lookup failed".
 *
 * @param err The error thrown by a DNS lookup.
 * @returns true when the error means the queried name does not exist.
 */
function isNotFoundDnsError(err: unknown): boolean {
  /** The machine-readable code of the DNS failure. */
  const code = getDnsErrorCode(err);
  return code === "ENOTFOUND" || code === "ENODATA";
}

/**
 * Detects a DNSBL provider's "refused" answer.
 *
 * Providers answer 127.255.255.254 / 127.255.255.255 when they decline the
 * query (rate limit, or a missing/invalid API key). This must never be
 * mistaken for a listing.
 *
 * @param ip An address returned by a DNSBL lookup.
 * @returns true when the address is one of the refusal codes.
 */
export function isRefusedDnsblIp(ip: string): boolean {
  return ip === "127.255.255.254" || ip === "127.255.255.255" || ip.startsWith("127.255.255.");
}

/**
 * The address a DNSBL provider returns when it has blocked the querying
 * resolver/client IP (SURBL does this when its free usage policy is exceeded).
 */
export const BLOCKED_ACCESS_DNSBL_IP = "127.0.0.1";

/**
 * Detects a DNSBL provider's "your access is blocked" answer.
 *
 * Some DNSBL providers (SURBL in particular) answer 127.0.0.1 to signal that the
 * querying resolver/client IP itself is blocked, not that the target is listed.
 * SURBL never sets the 2^0 bit of its multi listmask (its all-bits testpoint is
 * 127.0.0.254), so 127.0.0.1 can never be a genuine SURBL listing code.
 *
 * @param ip An address returned by a DNSBL lookup.
 * @returns true when the address means the query itself was blocked.
 */
export function isBlockedAccessDnsblIp(ip: string): boolean {
  return ip === BLOCKED_ACCESS_DNSBL_IP;
}

/**
 * Reverses the octets of an IPv4 address into DNSBL query order.
 *
 * "1.2.3.4" becomes "4.3.2.1", the form every DNSBL expects when building a
 * query host such as "4.3.2.1.score.senderscore.com".
 *
 * @param ip A dotted-quad IPv4 address.
 * @returns The same address with its octets in reverse order.
 */
export function reverseIpv4(ip: string): string {
  return ip.split(".").reverse().join(".");
}

/**
 * Meaning of each Spamhaus DBL return code.
 *
 * Maps the listing address a DBL query returns to a short description, so the
 * report can say "127.0.1.2 (Spam domain)" instead of just the bare address.
 */
const SPAMHAUS_DBL_CODES: Record<string, string> = {
  "127.0.1.2": "Spam domain",
  "127.0.1.4": "Phishing domain",
  "127.0.1.5": "Malware domain",
  "127.0.1.6": "Botnet C&C domain",
  "127.0.1.102": "Abused legit spam",
  "127.0.1.103": "Abused spammed redirector domain",
  "127.0.1.104": "Abused legit phish",
  "127.0.1.105": "Abused legit malware",
  "127.0.1.106": "Abused legit botnet C&C",
};

/**
 * Renders Spamhaus DBL return codes with their meanings.
 *
 * @param codes The listing addresses returned by the DBL query.
 * @returns A comma-separated list such as "127.0.1.2 (Spam domain)".
 */
function describeSpamhausDblCodes(codes: string[]): string {
  return codes
    .map((code) => {
      /** The documented meaning of this listing code, when it is a known one. */
    const meaning = SPAMHAUS_DBL_CODES[code];
      return meaning ? `${code} (${meaning})` : code;
    })
    .join(", ");
}

/**
 * Renders SURBL return codes with the list bits they encode.
 *
 * SURBL's multi list (multi.surbl.org) packs several list memberships into the
 * bits of the last octet; the documented bit positions are unpacked here into
 * readable labels such as "Phishing (PH)" or "Abuse (ABUSE)".
 *
 * @param codes The listing addresses returned by the SURBL query.
 * @returns A comma-separated list of "address (Label, Label)" strings.
 */
export function describeSurblCodes(codes: string[]): string {
  /** The readable label built for each code, joined at the end. */
  const labels: string[] = [];
  for (const code of codes) {
    /** The four octets of the return code. */
    const parts = code.split(".");
    /** The last octet, which carries the list bitmask. */
    const lastOctet = Number(parts[3]);
    if (!Number.isInteger(lastOctet)) {
      labels.push(code);
      continue;
    }
    /** The list names encoded in this code's bitmask. */
    const flags: string[] = [];
    // Bit positions documented at https://surbl.org/lists for multi.surbl.org.
    if (lastOctet & 2) flags.push("SpamCop (SC)");
    if (lastOctet & 4) flags.push("Disposable mail (DM)");
    if (lastOctet & 8) flags.push("Phishing (PH)");
    if (lastOctet & 16) flags.push("Malware (MW)");
    if (lastOctet & 32) flags.push("Click tracker (CT)");
    if (lastOctet & 64) flags.push("Abuse (ABUSE)");
    if (lastOctet & 128) flags.push("Cracked (CR)");
    labels.push(flags.length > 0 ? `${code} (${flags.join(", ")})` : code);
  }
  return labels.join(", ");
}

/**
 * Classifies the addresses a DNSBL query returned.
 *
 * The order of the checks matters. A blocked-access answer and a refusal are
 * reported as "could_not_check" (the provider would not answer, which says
 * nothing about the target), and only then are 127.x addresses treated as
 * genuine listings.
 *
 * @param providerName  Name of the list, used in the summary text (e.g. "SURBL").
 * @param addresses     The addresses the provider returned.
 * @param describeCodes Optional decoder that turns codes into readable details.
 * @returns A CheckResult whose status is "listed", "could_not_check", or (for an
 *          unexpected non-loopback answer) "could_not_check" with the raw addresses.
 */
export function classifyDnsblResponse(
  providerName: string,
  addresses: string[],
  describeCodes?: (codes: string[]) => string
): CheckResult {
  /** Addresses meaning "your access is blocked" - not a listing. */
  const blocked = addresses.filter(isBlockedAccessDnsblIp);
  if (blocked.length > 0) {
    return {
      status: "could_not_check",
      summary: `${providerName} query could not be completed`,
      reason: `Access blocked by provider [${blocked.join(", ")}] — this resolver/client IP is blocked from querying the list (SURBL returns 127.0.0.1 in this case, e.g. when its free usage policy is exceeded)`,
      returnCodes: blocked,
    };
  }

  /** Addresses meaning the provider refused the query - not a listing. */
  const refused = addresses.filter(isRefusedDnsblIp);
  if (refused.length > 0) {
    return {
      status: "could_not_check",
      summary: `${providerName} query could not be completed`,
      reason: `Query refused by provider (rate limit or invalid/missing key) [${refused.join(", ")}]`,
      returnCodes: refused,
    };
  }

  /** Addresses in the 127.0.0.0/8 range - the genuine listing codes. */
  const listingCodes = addresses.filter((ip) => ip.startsWith("127."));
  if (listingCodes.length > 0) {
    /** The decoded meaning of the listing codes, when a decoder was supplied. */
    const detailText = describeCodes
      ? describeCodes(listingCodes)
      : listingCodes.join(", ");
    return {
      status: "listed",
      summary: `Listed on ${providerName}`,
      returnCodes: listingCodes,
      details: detailText,
    };
  }

  return {
    status: "could_not_check",
    summary: `${providerName} returned an unexpected response`,
    reason: `Unexpected DNS response: ${addresses.join(", ")}`,
    returnCodes: addresses,
  };
}

/**
 * Checks a domain against the Spamhaus Domain Block List (DBL).
 *
 * The DQS free tier requires a query key, so the check is skipped with a
 * "could_not_check" result when SPAMHAUS_DQS_KEY is missing.
 *
 * @param domain    The domain to look up.
 * @param resolver  The DNS resolver to query with.
 * @param dqsKey    Spamhaus DQS key; defaults to the SPAMHAUS_DQS_KEY env var.
 * @returns The listing result for the domain.
 */
export async function checkSpamhausDbl(
  domain: string,
  resolver: Resolver,
  dqsKey = process.env.SPAMHAUS_DQS_KEY?.trim()
): Promise<CheckResult> {
  if (!dqsKey || dqsKey === "your_key_here") {
    return {
      status: "could_not_check",
      summary: "Spamhaus DBL skipped",
      reason: "SPAMHAUS_DQS_KEY not configured",
    };
  }

  /** The DQS query host: <domain>.<dqs-key>.dbl.dq.spamhaus.net. */
  const queryHost = `${domain}.${dqsKey}.dbl.dq.spamhaus.net`;
  try {
    /** The addresses the DBL query returned (empty when the domain is not listed). */
    const addresses = await withTimeout(
      resolve4Cached(queryHost, resolver),
      DNS_QUERY_TIMEOUT_MS,
      "Spamhaus DBL"
    );
    return classifyDnsblResponse(
      "Spamhaus DBL",
      addresses,
      describeSpamhausDblCodes
    );
  } catch (err) {
    if (isNotFoundDnsError(err)) {
      return {
        status: "clean",
        summary: "Not listed on Spamhaus DBL",
      };
    }
    return {
      status: "could_not_check",
      summary: "Spamhaus DBL lookup failed",
      reason: formatDnsFailureReason(err),
    };
  }
}

/**
 * Checks a domain against SURBL (multi.surbl.org).
 *
 * @param domain    The domain to look up.
 * @param resolver  The DNS resolver to query with.
 * @returns The listing result for the domain; NXDOMAIN means "not listed".
 */
export async function checkSurbl(
  domain: string,
  resolver: Resolver
): Promise<CheckResult> {
  /** The SURBL query host: <domain>.multi.surbl.org. */
  const queryHost = `${domain}.multi.surbl.org`;
  try {
    /** The addresses the SURBL query returned (empty when the domain is not listed). */
    const addresses = await withTimeout(
      resolve4Cached(queryHost, resolver),
      DNS_QUERY_TIMEOUT_MS,
      "SURBL"
    );
    return classifyDnsblResponse("SURBL", addresses, describeSurblCodes);
  } catch (err) {
    if (isNotFoundDnsError(err)) {
      return {
        status: "clean",
        summary: "Not listed on SURBL",
      };
    }
    return {
      status: "could_not_check",
      summary: "SURBL lookup failed",
      reason: formatDnsFailureReason(err),
    };
  }
}

/**
 * Turns a Sender Score reputation answer into a scored result.
 *
 * Sender Score encodes the reputation of an IP in the last octet of the
 * returned address (127.0.4.<score>). A score below 70 means poor sending
 * reputation and is reported as "listed"; 70 and above is "clean".
 *
 * @param addresses The addresses returned by the reputation query.
 * @returns The reputation result, with the score when one could be read.
 */
export function classifySenderScoreReputation(
  addresses: string[]
): SenderScoreIpResult["reputation"] {
  /** Addresses meaning the provider refused the query - no score can be read. */
  const refused = addresses.filter(isRefusedDnsblIp);
  if (refused.length > 0) {
    return {
      status: "could_not_check",
      score: null,
      summary: "Sender Score reputation unavailable",
      reason: `Query refused by provider (rate limit or invalid/missing key) [${refused.join(", ")}]`,
      returnCodes: refused,
    };
  }

  for (const addr of addresses) {
    /** The match for the Sender Score address pattern, which encodes the score. */
    const match = /^127\.0\.4\.(\d{1,3})$/.exec(addr);
    if (match) {
      /** The reputation score 0-100 read out of the address. */
      const score = Number(match[1]);
      if (score >= 0 && score <= 100) {
        if (score < 70) {
          return {
            status: "listed",
            score,
            summary: `Low Sender Score (${score}/100)`,
            returnCodes: [addr],
            details: "Score below 70 indicates poor sending reputation.",
          };
        }
        return {
          status: "clean",
          score,
          summary: `Sender Score ${score}/100`,
          returnCodes: [addr],
        };
      }
    }
  }

  return {
    status: "could_not_check",
    score: null,
    summary: "Sender Score reputation unavailable",
    reason: `Unexpected DNS response: ${addresses.join(", ")}`,
    returnCodes: addresses,
  };
}

/**
 * Looks up both the Sender Score reputation and the blocklist status of one IP.
 *
 * The two queries are independent and run in parallel; each is allowed to fail
 * on its own without hiding the other's result.
 *
 * @param ip        The public IPv4 address to check.
 * @param resolver  The DNS resolver to query with.
 * @returns The IP, its reversed form, and the reputation and blocklist results.
 */
export async function checkSenderScoreForIp(
  ip: string,
  resolver: Resolver
): Promise<SenderScoreIpResult> {
  /** The IP in reversed DNSBL order. */
  const reversedIp = reverseIpv4(ip);
  /** Query host for the reputation score of the IP. */
  const reputationHost = `${reversedIp}.score.senderscore.com`;
  /** Query host for the Sender Score blocklist membership of the IP. */
  const blocklistHost = `${reversedIp}.bl.score.senderscore.com`;

  /**
   * The two query outcomes. Reputation and blocklist are queried in parallel,
   * and allSettled keeps a failure of one from discarding the other.
   */
  const [repOutcome, blOutcome] = await Promise.allSettled([
    withTimeout(
      resolve4Cached(reputationHost, resolver),
      DNS_QUERY_TIMEOUT_MS,
      `Sender Score reputation (${ip})`
    ),
    withTimeout(
      resolve4Cached(blocklistHost, resolver),
      DNS_QUERY_TIMEOUT_MS,
      `Sender Score blocklist (${ip})`
    ),
  ]);

  /** The reputation result, taken from the query or synthesised from its failure. */
  let reputation: SenderScoreIpResult["reputation"];
  if (repOutcome.status === "fulfilled") {
    reputation = classifySenderScoreReputation(repOutcome.value);
  } else if (isNotFoundDnsError(repOutcome.reason)) {
    reputation = {
      status: "could_not_check",
      score: null,
      summary: "Sender Score unavailable",
      reason: "No Sender Score data published for this IP (NXDOMAIN)",
    };
  } else {
    reputation = {
      status: "could_not_check",
      score: null,
      summary: "Sender Score lookup failed",
      reason: formatDnsFailureReason(repOutcome.reason),
    };
  }

  /** The blocklist result, taken from the query or synthesised from its failure. */
  let blocklist: CheckResult;
  if (blOutcome.status === "fulfilled") {
    blocklist = classifyDnsblResponse("Sender Score Blocklist", blOutcome.value);
  } else if (isNotFoundDnsError(blOutcome.reason)) {
    blocklist = {
      status: "clean",
      summary: "Not listed on Sender Score Blocklist",
    };
  } else {
    blocklist = {
      status: "could_not_check",
      summary: "Sender Score Blocklist lookup failed",
      reason: formatDnsFailureReason(blOutcome.reason),
    };
  }

  return { ip, reversedIp, reputation, blocklist };
}

/**
 * The set of SPF mechanism and modifier tokens the parser accepts.
 *
 * Every term of an SPF record must match at least one of these patterns, and
 * each pattern covers one form: the "all" qualifier, the a/mx/ptr mechanisms,
 * ip4/ip6, the include/exists mechanisms and the redirect/exp modifiers.
 */
const VALID_SPF_TOKEN_PATTERNS = [
  /^[+\-~?]?all$/i,
  /^[+\-~?]?a(?::[^\s/]+)?(?:\/\d{1,3}(?:\/\/\d{1,3})?)?$/i,
  /^[+\-~?]?mx(?::[^\s/]+)?(?:\/\d{1,3}(?:\/\/\d{1,3})?)?$/i,
  /^[+\-~?]?ptr(?::[^\s/]+)?$/i,
  /^[+\-~?]?ip4:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?:\/(?:3[0-2]|[12]?\d))?$/i,
  /^[+\-~?]?ip6:[0-9a-f:]+(?:\/(?:12[0-8]|1[01]\d|[1-9]?\d))?$/i,
  /^[+\-~?]?include:[^\s]+$/i,
  /^[+\-~?]?exists:[^\s]+$/i,
  /^redirect=[^\s]+$/i,
  /^exp=[^\s]+$/i,
  /^[a-z][a-z0-9_.-]*=[^\s]*$/i,
];

/**
 * Parses the TXT records of a domain and judges its SPF policy.
 *
 * Rejects a missing record, more than one v=spf1 record (RFC 7208 allows
 * only one), malformed terms, and the permissive "+all"/"?all" qualifiers; a
 * terminal "~all" or "-all" (or a redirect=) is treated as clean.
 *
 * @param txtRecords The TXT records found on the domain.
 * @returns The SPF result, including the raw record and the terminal qualifier.
 */
export function parseSpfRecords(txtRecords: string[]): SpfCheckResult {
  /** Only the TXT records that actually start with v=spf1. */
  const spfRecords = txtRecords.filter((record) =>
    /^v=spf1(?:\s|$)/i.test(record.trim())
  );

  if (spfRecords.length === 0) {
    return {
      status: "listed",
      found: false,
      valid: false,
      rawRecord: null,
      allRecords: [],
      qualifier: "missing",
      summary: "No SPF record found",
      details: "Domain has no TXT record starting with v=spf1.",
    };
  }

  if (spfRecords.length > 1) {
    return {
      status: "listed",
      found: true,
      valid: false,
      rawRecord: spfRecords[0],
      allRecords: spfRecords,
      qualifier: "missing",
      summary: `Multiple SPF records found (${spfRecords.length})`,
      details: "RFC 7208 permits only one v=spf1 record per domain.",
    };
  }

  /** The SPF record itself, trimmed. */
  const rawRecord = spfRecords[0].trim();
  /** The record split into whitespace-separated tokens. */
  const tokens = rawRecord.split(/\s+/);
  /** The tokens after the leading "v=spf1" version term. */
  const terms = tokens.slice(1);

  /** Whether every term matched one of the accepted SPF patterns. */
  let valid = true;
  /** The terminal "all" qualifier, e.g. "-all"; "missing" when there is none. */
  let qualifier: SpfQualifier = "missing";
  /** Whether the record uses a redirect= modifier instead of an "all" qualifier. */
  let hasRedirect = false;

  for (const term of terms) {
    /** Whether this term matches one of the accepted SPF patterns. */
    /** Whether this term matches one of the accepted SPF patterns. */
    const matchesPattern = VALID_SPF_TOKEN_PATTERNS.some((re) => re.test(term));
    if (!matchesPattern) {
      valid = false;
    }

    /** The match for the terminal "all" term, when this term is one. */
    const allMatch = /^([+\-~?])?all$/i.exec(term);
    if (allMatch) {
      /** The qualifier character; defaults to "+" when the term omits it. */
      const prefix = allMatch[1] ?? "+";
      qualifier = `${prefix}all` as SpfQualifier;
    }

    if (/^redirect=[^\s]+$/i.test(term)) {
      hasRedirect = true;
    }
  }

  if (!valid) {
    return {
      status: "listed",
      found: true,
      valid: false,
      rawRecord,
      allRecords: spfRecords,
      qualifier,
      summary: "SPF record has malformed syntax",
      details: "One or more SPF mechanisms or modifiers could not be parsed.",
    };
  }

  if (qualifier === "+all" || qualifier === "?all") {
    return {
      status: "listed",
      found: true,
      valid: true,
      rawRecord,
      allRecords: spfRecords,
      qualifier,
      summary: `Permissive SPF policy (${qualifier})`,
      details:
        qualifier === "+all"
          ? "+all allows any server on the internet to send as your domain."
          : "?all is neutral and offers no spoofing protection.",
    };
  }

  if (qualifier === "missing" && !hasRedirect) {
    return {
      status: "listed",
      found: true,
      valid: false,
      rawRecord,
      allRecords: spfRecords,
      qualifier: "missing",
      summary: "SPF record is missing an 'all' qualifier",
      details: "Publish a terminal ~all (SoftFail) or -all (HardFail) mechanism.",
    };
  }

  return {
    status: "clean",
    found: true,
    valid: true,
    rawRecord,
    allRecords: spfRecords,
    qualifier,
    summary:
      qualifier === "missing"
        ? "Valid SPF record (uses redirect=)"
        : `Valid SPF record (${qualifier})`,
  };
}

/**
 * Looks up the SPF record of a domain.
 *
 * @param domain    The domain whose TXT records are queried.
 * @param resolver  The DNS resolver to query with.
 * @returns The SPF result for the domain.
 */
export async function checkSpf(
  domain: string,
  resolver: Resolver
): Promise<SpfCheckResult> {
  try {
    /** The TXT record chunks returned for the domain. */
    const chunks = await withTimeout(
      resolver.resolveTxt(domain),
      DNS_QUERY_TIMEOUT_MS,
      `SPF (${domain})`
    );
    /** The TXT records of the domain, each string chunk rejoined into one value. */
    const txtRecords = chunks.map((entry) => entry.join(""));
    return parseSpfRecords(txtRecords);
  } catch (err) {
    if (isNotFoundDnsError(err)) {
      return parseSpfRecords([]);
    }
    return {
      status: "could_not_check",
      found: false,
      valid: false,
      rawRecord: null,
      allRecords: [],
      qualifier: "missing",
      summary: "SPF lookup failed",
      reason: formatDnsFailureReason(err),
    };
  }
}

/**
 * Parses the TXT records found at _dmarc and judges the DMARC policy.
 *
 * Rejects a missing record, more than one v=DMARC1 record, an unknown p=
 * value, and a record with no p= tag at all; p=none is valid but reported as
 * an issue because it only monitors and does not block spoofed mail.
 *
 * @param txtRecords The TXT records found under _dmarc.
 * @returns The DMARC result, including the raw record and the parsed policy.
 */
export function parseDmarcRecords(txtRecords: string[]): DmarcCheckResult {
  /** Only the TXT records that actually start with v=DMARC1. */
  const dmarcRecords = txtRecords.filter((record) =>
    /^\s*v=DMARC1(?:\s*;|\s*$)/i.test(record)
  );

  if (dmarcRecords.length === 0) {
    return {
      status: "listed",
      found: false,
      valid: false,
      rawRecord: null,
      allRecords: [],
      policy: "missing",
      summary: "No DMARC record found",
      details: "No TXT record starting with v=DMARC1 was found at _dmarc.",
    };
  }

  if (dmarcRecords.length > 1) {
    return {
      status: "listed",
      found: true,
      valid: false,
      rawRecord: dmarcRecords[0],
      allRecords: dmarcRecords,
      policy: "missing",
      summary: `Multiple DMARC records found (${dmarcRecords.length})`,
      details: "Only one v=DMARC1 record is permitted at _dmarc.",
    };
  }

  /** The DMARC record itself, trimmed. */
  const rawRecord = dmarcRecords[0].trim();
  /** The record split into its "tag=value" parts. */
  const tags = rawRecord
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean);

  /** The parsed p= policy; stays "missing" while no valid p= tag has been seen. */
  let policy: DmarcPolicy = "missing";
  /** The offending p= value when it is not one of none/quarantine/reject. */
  let invalidPolicyValue: string | null = null;

  for (const tag of tags) {
    /** Position of the "=" separating the tag name from its value, or -1. */
    const eqIndex = tag.indexOf("=");
    if (eqIndex <= 0) continue;
    /** The tag name, e.g. "p". */
    const key = tag.slice(0, eqIndex).trim().toLowerCase();
    /** The tag value, e.g. "reject". */
    const val = tag.slice(eqIndex + 1).trim().toLowerCase();
    if (key === "p") {
      if (val === "reject" || val === "quarantine" || val === "none") {
        policy = val;
      } else {
        invalidPolicyValue = val;
      }
    }
  }

  if (invalidPolicyValue !== null) {
    return {
      status: "listed",
      found: true,
      valid: false,
      rawRecord,
      allRecords: dmarcRecords,
      policy: "missing",
      summary: `Invalid DMARC policy p=${invalidPolicyValue}`,
      details: "Policy p= must be one of none, quarantine, or reject.",
    };
  }

  if (policy === "missing") {
    return {
      status: "listed",
      found: true,
      valid: false,
      rawRecord,
      allRecords: dmarcRecords,
      policy: "missing",
      summary: "DMARC record missing p= policy tag",
      details: "Add p=quarantine or p=reject to enforce DMARC.",
    };
  }

  if (policy === "none") {
    return {
      status: "listed",
      found: true,
      valid: true,
      rawRecord,
      allRecords: dmarcRecords,
      policy: "none",
      summary: "DMARC policy is monitoring-only (p=none)",
      details: "p=none does not quarantine or reject spoofed emails.",
    };
  }

  return {
    status: "clean",
    found: true,
    valid: true,
    rawRecord,
    allRecords: dmarcRecords,
    policy,
    summary: `Valid DMARC record (p=${policy})`,
  };
}

/**
 * Looks up the DMARC record of a domain at _dmarc.<domain>.
 *
 * @param domain    The domain to look up.
 * @param resolver  The DNS resolver to query with.
 * @returns The DMARC result for the domain.
 */
export async function checkDmarc(
  domain: string,
  resolver: Resolver
): Promise<DmarcCheckResult> {
  try {
    /** The TXT record chunks returned for _dmarc.<domain>. */
    const chunks = await withTimeout(
      resolver.resolveTxt(`_dmarc.${domain}`),
      DNS_QUERY_TIMEOUT_MS,
      `DMARC (_dmarc.${domain})`
    );
    /** The TXT records under _dmarc, each string chunk rejoined into one value. */
    const txtRecords = chunks.map((entry) => entry.join(""));
    return parseDmarcRecords(txtRecords);
  } catch (err) {
    if (isNotFoundDnsError(err)) {
      return parseDmarcRecords([]);
    }
    return {
      status: "could_not_check",
      found: false,
      valid: false,
      rawRecord: null,
      allRecords: [],
      policy: "missing",
      summary: "DMARC lookup failed",
      reason: formatDnsFailureReason(err),
    };
  }
}

/**
 * Looks up the MX records of a domain and resolves each mail server to IPs.
 *
 * MX records are sorted by priority, then every unique exchanger is resolved
 * to its IPv4 addresses. Those addresses are what the rest of the report
 * uses to check reputation (Sender Score).
 *
 * @param domain    The domain whose MX records are queried.
 * @param resolver  The DNS resolver to query with.
 * @returns The MX result, including each exchanger, its priority and its addresses.
 */
export async function checkMx(
  domain: string,
  resolver: Resolver
): Promise<MxCheckResult> {
  /** The raw MX records; left undefined when the lookup fails. */
  let mxRecords;
  try {
    mxRecords = await withTimeout(
      resolver.resolveMx(domain),
      DNS_QUERY_TIMEOUT_MS,
      `MX (${domain})`
    );
  } catch (err) {
    if (isNotFoundDnsError(err)) {
      return {
        status: "listed",
        records: [],
        resolvedIps: [],
        summary: "No MX records found",
        details: "Domain has no Mail Exchange (MX) records published.",
      };
    }
    return {
      status: "could_not_check",
      records: [],
      resolvedIps: [],
      summary: "MX lookup failed",
      reason: formatDnsFailureReason(err),
    };
  }

  /** The MX records ordered by ascending priority (lowest number = preferred). */
  const sorted = [...mxRecords].sort((a, b) => a.priority - b.priority);
  if (sorted.length === 0) {
    return {
      status: "listed",
      records: [],
      resolvedIps: [],
      summary: "No MX records found",
      details: "Domain returned an empty MX record set.",
    };
  }

  /** Distinct mail-server hostnames, so a hostname used twice is resolved only once. */
  const uniqueExchanges = Array.from(
    new Set(sorted.map((item) => item.exchange.toLowerCase().replace(/\.$/, "")))
  );

  /** The outcome of resolving each mail-server hostname to its addresses. */
  const aOutcomes = await Promise.allSettled(
    uniqueExchanges.map((host) =>
      withTimeout(
        resolver.resolve4(host),
        DNS_QUERY_TIMEOUT_MS,
        `MX A (${host})`
      )
    )
  );

  /** Resolved IPv4 addresses per mail-server hostname. */
  const addressesByHost = new Map<string, string[]>();
  /** Why a hostname could not be resolved (empty when it resolved fine). */
  const errorsByHost = new Map<string, string>();
  /** Whether any hostname failed for a transient reason (timeout/SERVFAIL) rather than "no A record". */
  let hadTransientFailure = false;

  uniqueExchanges.forEach((host, idx) => {
    /** The result of resolving this particular hostname. */
    const outcome = aOutcomes[idx];
    if (outcome.status === "fulfilled") {
      addressesByHost.set(host, outcome.value);
    } else if (isNotFoundDnsError(outcome.reason)) {
      addressesByHost.set(host, []);
      errorsByHost.set(host, "No IPv4 A record found");
    } else {
      hadTransientFailure = true;
      addressesByHost.set(host, []);
      errorsByHost.set(host, formatDnsFailureReason(outcome.reason));
    }
  });

  /** One entry per MX record, in priority order. */
  const entries: MxRecordEntry[] = sorted.map((mx) => {
    /** The exchanger hostname, normalised for display and lookups. */
    const host = mx.exchange.toLowerCase().replace(/\.$/, "");
    return {
      exchange: host,
      priority: mx.priority,
      addresses: addressesByHost.get(host) ?? [],
      lookupError: errorsByHost.get(host),
    };
  });

  /** Every distinct IPv4 address any mail server resolves to. */
  const resolvedIps = Array.from(
    new Set(entries.flatMap((entry) => entry.addresses))
  );

  if (resolvedIps.length === 0) {
    if (hadTransientFailure) {
      return {
        status: "could_not_check",
        records: entries,
        resolvedIps: [],
        summary: "Could not resolve MX host IPv4 addresses",
        reason: "One or more MX A-record lookups timed out or failed",
      };
    }
    return {
      status: "listed",
      records: entries,
      resolvedIps: [],
      summary: "MX hostnames do not resolve to any IPv4 addresses",
      details: "Mail servers must resolve to valid public A records.",
    };
  }

  return {
    status: "clean",
    records: entries,
    resolvedIps,
    summary: `Found ${entries.length} MX record${entries.length === 1 ? "" : "s"} resolving to ${resolvedIps.length} IPv4 address${resolvedIps.length === 1 ? "" : "es"}`,
  };
}

/**
 * Performs a Reverse DNS check with forward confirmation (FCrDNS).
 *
 * The IP is resolved to its PTR hostname(s), then each hostname is resolved
 * forward again. The check only passes when one of them points back at the
 * original IP.
 *
 * @param ip        The IPv4 address to check.
 * @param resolver  The DNS resolver to query with.
 * @returns The reverse-DNS result, including the PTR names and the forward addresses.
 */
export async function checkReverseDns(
  ip: string,
  resolver: Resolver
): Promise<ReverseDnsCheckResult> {
  /** The PTR hostnames the IP resolves to, lower-cased and without the trailing dot. */
  let ptrHostnames: string[];
  try {
    /** The PTR hostnames the address resolves to. */
    const rawPtrs = await withTimeout(
      resolver.reverse(ip),
      DNS_QUERY_TIMEOUT_MS,
      `PTR (${ip})`
    );
    ptrHostnames = rawPtrs.map((h) => h.toLowerCase().replace(/\.$/, ""));
  } catch (err) {
    if (isNotFoundDnsError(err)) {
      return {
        status: "listed",
        ptrHostnames: [],
        forwardAddressesByHost: {},
        fcrdnsVerified: false,
        summary: "No Reverse DNS (PTR) record found",
        details: "Sending IPs without PTR records are frequently rejected.",
      };
    }
    return {
      status: "could_not_check",
      ptrHostnames: [],
      forwardAddressesByHost: {},
      fcrdnsVerified: false,
      summary: "Reverse DNS lookup failed",
      reason: formatDnsFailureReason(err),
    };
  }

  if (ptrHostnames.length === 0) {
    return {
      status: "listed",
      ptrHostnames: [],
      forwardAddressesByHost: {},
      fcrdnsVerified: false,
      summary: "No Reverse DNS (PTR) record found",
    };
  }

  /** The outcome of resolving each PTR hostname back to its addresses. */
  const forwardOutcomes = await Promise.allSettled(
    ptrHostnames.map((host) =>
      withTimeout(
        resolver.resolve4(host),
        DNS_QUERY_TIMEOUT_MS,
        `Forward A (${host})`
      )
    )
  );

  /** Forward-resolved IPv4 addresses for each PTR hostname. */
  const forwardAddressesByHost: Record<string, string[]> = {};
  /** Whether any forward lookup failed for a transient reason rather than "no A record". */
  let hadTransientFailure = false;
  /** True once a PTR hostname has been confirmed to resolve back to the original IP. */
  let fcrdnsVerified = false;

  ptrHostnames.forEach((host, idx) => {
    /** The result of forward-resolving this particular PTR hostname. */
    const outcome = forwardOutcomes[idx];
    if (outcome.status === "fulfilled") {
      forwardAddressesByHost[host] = outcome.value;
      if (outcome.value.includes(ip)) {
        fcrdnsVerified = true;
      }
    } else {
      forwardAddressesByHost[host] = [];
      if (!isNotFoundDnsError(outcome.reason)) {
        hadTransientFailure = true;
      }
    }
  });

  if (fcrdnsVerified) {
    return {
      status: "clean",
      ptrHostnames,
      forwardAddressesByHost,
      fcrdnsVerified: true,
      summary: `FCrDNS verified (${ptrHostnames[0]})`,
    };
  }

  if (hadTransientFailure) {
    return {
      status: "could_not_check",
      ptrHostnames,
      forwardAddressesByHost,
      fcrdnsVerified: false,
      summary: "Forward-Confirmed Reverse DNS check incomplete",
      reason: "Forward A-record lookup for the PTR hostname timed out or failed",
    };
  }

  return {
    status: "listed",
    ptrHostnames,
    forwardAddressesByHost,
    fcrdnsVerified: false,
    summary: "Reverse DNS (FCrDNS) mismatch",
    details: `PTR (${ptrHostnames.join(", ")}) does not resolve back to ${ip}.`,
  };
}

/**
 * Turns the checks of a domain into a single prioritised verdict.
 *
 * The order encodes the fix order: an active blocklist listing is the most
 * urgent, then missing MX records, then SPF, then DMARC, then a low Sender
 * Score. Checks that could not be completed are named in the headline instead
 * of being silently treated as passed.
 *
 * @param checks The collected results for the domain.
 * @returns The verdict severity and the headline shown in the banner.
 */
export function generateDomainVerdict(checks: DomainChecksReport): VerdictResult {
  // 1. Active blocklist listings (highest priority)
  /** The blocklists the domain was found on; non-empty means a critical verdict. */
  const listedProviders: string[] = [];
  if (checks.spamhausDbl.status === "listed") {
    listedProviders.push("Spamhaus DBL");
  }
  if (checks.surbl.status === "listed") {
    listedProviders.push("SURBL");
  }
  /** The mail-server IPs that appear on the Sender Score blocklist. */
  const blocklistedIps = checks.senderScores
    .filter((entry) => entry.blocklist.status === "listed")
    .map((entry) => entry.ip);
  if (blocklistedIps.length > 0) {
    listedProviders.push(
      `Sender Score Blocklist (${blocklistedIps.join(", ")})`
    );
  }
  if (listedProviders.length > 0) {
    return {
      severity: "critical",
      headline: `Listed on ${listedProviders.join(" and ")} — identify and stop any spam source, then request delisting first.`,
    };
  }

  // 2. Missing or invalid MX records
  if (checks.mx.status === "listed") {
    return {
      severity: "critical",
      headline:
        checks.mx.records.length === 0
          ? "No valid MX records found — configure MX records pointing to resolvable mail servers first."
          : "MX hostnames do not resolve to IPv4 addresses — fix the A records for your mail servers first.",
    };
  }

  // 3. Missing, invalid, or permissive SPF
  if (checks.spf.status === "listed") {
    if (!checks.spf.found || !checks.spf.valid) {
      return {
        severity: "critical",
        headline:
          checks.spf.allRecords.length > 1
            ? "Multiple SPF records found — consolidate them into a single valid v=spf1 record ending in ~all or -all."
            : "Missing or invalid SPF record — publish a single valid v=spf1 TXT record ending in ~all or -all.",
      };
    }
    return {
      severity: "warning",
      headline: `Permissive SPF qualifier (${checks.spf.qualifier}) leaves your domain open to spoofing — tighten it to ~all or -all.`,
    };
  }

  // 4. Missing DMARC or p=none
  if (checks.dmarc.status === "listed") {
    if (!checks.dmarc.found || !checks.dmarc.valid || checks.dmarc.policy === "missing") {
      return {
        severity: "warning",
        headline:
          "Missing or invalid DMARC record — add a v=DMARC1 record at _dmarc with p=quarantine or p=reject.",
      };
    }
    return {
      severity: "warning",
      headline:
        "DMARC is set to p=none (monitoring only) — upgrade to p=quarantine or p=reject to block spoofed mail.",
    };
  }

  // 5. Low Sender Score (< 70)
  /** The mail-server IPs whose reputation score is below 70. */
  const lowScoreIps = checks.senderScores.filter(
    (entry) =>
      entry.reputation.status === "listed" && entry.reputation.score !== null
  );
  if (lowScoreIps.length > 0) {
    /** The entry with the worst score of all the low-scoring IPs. */
    const lowest = lowScoreIps.reduce((min, cur) =>
      (cur.reputation.score ?? 100) < (min.reputation.score ?? 100) ? cur : min
    );
    return {
      severity: "warning",
      headline: `Low Sender Score (${lowest.reputation.score}/100 on ${lowest.ip}) — investigate bounce rates, complaint volume, and sending authentication.`,
    };
  }

  // 6. Clean pass (noting any checks that could not be completed)
  /** The checks that could not be completed, named in the verdict headline. */
  const incomplete: string[] = [];
  if (checks.mx.status === "could_not_check") incomplete.push("MX");
  if (checks.spamhausDbl.status === "could_not_check") incomplete.push("Spamhaus DBL");
  if (checks.surbl.status === "could_not_check") incomplete.push("SURBL");
  if (checks.spf.status === "could_not_check") incomplete.push("SPF");
  if (checks.dmarc.status === "could_not_check") incomplete.push("DMARC");
  if (
    checks.senderScores.some(
      (s) =>
        s.reputation.status === "could_not_check" ||
        s.blocklist.status === "could_not_check"
    )
  ) {
    incomplete.push("Sender Score");
  }

  if (incomplete.length > 0) {
    return {
      severity: "clean",
      headline: `No critical deliverability issues found among completed checks (could not verify: ${incomplete.join(", ")}).`,
    };
  }

  return {
    severity: "clean",
    headline:
      "No critical deliverability issues found — MX, SPF, DMARC, and blocklist checks all passed cleanly.",
  };
}

/**
 * Turns the checks of an IP address into a single prioritised verdict.
 *
 * The order mirrors the domain verdict: an active blocklist listing first,
 * then a missing or mismatched Reverse DNS record, then a low Sender Score.
 *
 * @param ip     The IP that was checked.
 * @param checks The collected results for the IP.
 * @returns The verdict severity and the headline shown in the banner.
 */
export function generateIpVerdict(
  ip: string,
  checks: IpChecksReport
): VerdictResult {
  // 1. Active blocklist listing
  if (checks.senderScore.blocklist.status === "listed") {
    return {
      severity: "critical",
      headline: `${ip} is listed on the Sender Score Blocklist — investigate compromised accounts or spam activity and request delisting first.`,
    };
  }

  // 2. Missing or mismatched Reverse DNS (FCrDNS)
  if (checks.reverseDns.status === "listed") {
    return {
      severity: "critical",
      headline:
        checks.reverseDns.ptrHostnames.length === 0
          ? `No PTR (reverse DNS) record found for ${ip} — configure a PTR record and matching forward A record first.`
          : `Reverse DNS mismatch for ${ip} — ensure the PTR hostname (${checks.reverseDns.ptrHostnames[0]}) resolves back to ${ip}.`,
    };
  }

  // 5. Low Sender Score (< 70)
  if (
    checks.senderScore.reputation.status === "listed" &&
    checks.senderScore.reputation.score !== null
  ) {
    return {
      severity: "warning",
      headline: `Poor sending reputation on ${ip} (Sender Score ${checks.senderScore.reputation.score}/100) — review sending volume, bounces, and spam complaints.`,
    };
  }

  // 6. Clean pass
  /** The checks that could not be completed, named in the verdict headline. */
  const incomplete: string[] = [];
  if (checks.senderScore.blocklist.status === "could_not_check") {
    incomplete.push("Sender Score Blocklist");
  }
  if (checks.senderScore.reputation.status === "could_not_check") {
    incomplete.push("Sender Score Reputation");
  }
  if (checks.reverseDns.status === "could_not_check") {
    incomplete.push("Reverse DNS");
  }

  if (incomplete.length > 0) {
    return {
      severity: "clean",
      headline: `No critical issues found for ${ip} among completed checks (could not verify: ${incomplete.join(", ")}).`,
    };
  }

  return {
    severity: "clean",
    headline: `No critical issues found for ${ip} — Reverse DNS (FCrDNS) and Sender Score checks passed cleanly.`,
  };
}

/**
 * Builds the DNS resolver used for every lookup.
 *
 * Uses the DNS_SERVERS env var when it is set. Otherwise the system resolver
 * is inspected, and if it only points at loopback resolvers, Google and
 * Cloudflare are used instead — because 1.1.1.1 answers SERVFAIL for the whole
 * multi.surbl.org zone, so 8.8.8.8 has to come first or every SURBL lookup
 * waits out the timeout.
 *
 * @returns A resolver configured with a 3.5s timeout and a single try.
 */
export function createResolver(): Resolver {
  /** The resolver instance; per-query deadlines are handled separately by withTimeout(). */
  const resolver = new Resolver({ timeout: 3500, tries: 1 });
  /** The DNS servers requested through the DNS_SERVERS env var, if any. */
  const customServers = process.env.DNS_SERVERS?.split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (customServers && customServers.length > 0) {
    resolver.setServers(customServers);
    return resolver;
  }

  /** The resolvers Node.js would use by default. */
  const systemServers = resolver.getServers();
  /** Whether at least one of them can actually reach the internet. */
  const hasNonLoopback = systemServers.some(
    (addr) => !addr.startsWith("127.") && addr !== "::1"
  );
  if (!hasNonLoopback) {
    // 8.8.8.8 first on purpose: 1.1.1.1 answers SERVFAIL for the entire
    // multi.surbl.org zone, so c-ares waits out its timeout before falling
    // through and a ~280ms SURBL lookup becomes a ~4s one that gates the
    // whole report.
    resolver.setServers(["8.8.8.8", "1.1.1.1"]);
  }

  return resolver;
}

/**
 * Runs the complete deliverability check for a domain or an IP address.
 *
 * For a domain it runs MX, Spamhaus DBL, SURBL, SPF and DMARC in parallel and
 * then checks the reputation of every mail-server IP the MX records resolved
 * to. For an IP it checks Sender Score and Reverse DNS. Each check is allowed
 * to fail on its own; a failure becomes a "could_not_check" entry rather than
 * aborting the whole report.
 *
 * @param target  The domain name or IPv4 address to check.
 * @param type    Which set of checks to run.
 * @returns The full DeliverabilityReport, including the prioritised verdict.
 */
export async function runDeliverabilityCheck(
  target: string,
  type: "domain" | "ipv4"
): Promise<DeliverabilityReport> {
  /** The resolver shared by every lookup in this run. */
  const resolver = createResolver();
  /** ISO timestamp of when the check started. */
  const checkedAt = new Date().toISOString();

  if (type === "domain") {
    /** The outcomes of the five domain checks, which run in parallel. */
    const [mxRes, dblRes, surblRes, spfRes, dmarcRes] =
      await Promise.allSettled([
        checkMx(target, resolver),
        checkSpamhausDbl(target, resolver),
        checkSurbl(target, resolver),
        checkSpf(target, resolver),
        checkDmarc(target, resolver),
      ]);

    /** The MX result, or a "could_not_check" entry if the lookup threw. */
    const mx: MxCheckResult =
      mxRes.status === "fulfilled"
        ? mxRes.value
        : {
            status: "could_not_check",
            records: [],
            resolvedIps: [],
            summary: "MX lookup failed",
            reason: formatDnsFailureReason(mxRes.reason),
          };

    /** The Spamhaus DBL result, or a "could_not_check" entry if the lookup threw. */
    const spamhausDbl: CheckResult =
      dblRes.status === "fulfilled"
        ? dblRes.value
        : {
            status: "could_not_check",
            summary: "Spamhaus DBL lookup failed",
            reason: formatDnsFailureReason(dblRes.reason),
          };

    /** The SURBL result, or a "could_not_check" entry if the lookup threw. */
    const surbl: CheckResult =
      surblRes.status === "fulfilled"
        ? surblRes.value
        : {
            status: "could_not_check",
            summary: "SURBL lookup failed",
            reason: formatDnsFailureReason(surblRes.reason),
          };

    /** The SPF result, or a "could_not_check" entry if the lookup threw. */
    const spf: SpfCheckResult =
      spfRes.status === "fulfilled"
        ? spfRes.value
        : {
            status: "could_not_check",
            found: false,
            valid: false,
            rawRecord: null,
            allRecords: [],
            qualifier: "missing",
            summary: "SPF lookup failed",
            reason: formatDnsFailureReason(spfRes.reason),
          };

    /** The DMARC result, or a "could_not_check" entry if the lookup threw. */
    const dmarc: DmarcCheckResult =
      dmarcRes.status === "fulfilled"
        ? dmarcRes.value
        : {
            status: "could_not_check",
            found: false,
            valid: false,
            rawRecord: null,
            allRecords: [],
            policy: "missing",
            summary: "DMARC lookup failed",
            reason: formatDnsFailureReason(dmarcRes.reason),
          };

    /** The outcomes of the reputation check for every resolved mail-server IP. */
    const senderScoreOutcomes = await Promise.allSettled(
      mx.resolvedIps.map((ip) => checkSenderScoreForIp(ip, resolver))
    );

    /** One reputation entry per resolved mail-server IP. */
    const senderScores: SenderScoreIpResult[] = mx.resolvedIps.map(
      (ip, idx) => {
        /** The result for this particular mail-server IP. */
        const outcome = senderScoreOutcomes[idx];
        if (outcome.status === "fulfilled") {
          return outcome.value;
        }
        return {
          ip,
          reversedIp: reverseIpv4(ip),
          reputation: {
            status: "could_not_check",
            score: null,
            summary: "Sender Score lookup failed",
            reason: formatDnsFailureReason(outcome.reason),
          },
          blocklist: {
            status: "could_not_check",
            summary: "Sender Score Blocklist lookup failed",
            reason: formatDnsFailureReason(outcome.reason),
          },
        };
      }
    );

    /** All of the checks performed for this domain. */
    const domainChecks: DomainChecksReport = {
      mx,
      spamhausDbl,
      surbl,
      senderScores,
      spf,
      dmarc,
    };

    return {
      target,
      type: "domain",
      checkedAt,
      verdict: generateDomainVerdict(domainChecks),
      domainChecks,
    };
  }

  // IPv4 checks
  /** The outcomes of the two IP checks, which run in parallel. */
  const [senderScoreOutcome, reverseDnsOutcome] = await Promise.allSettled([
    checkSenderScoreForIp(target, resolver),
    checkReverseDns(target, resolver),
  ]);

  /** The reputation entry for the IP, or a "could_not_check" entry if the lookup threw. */
  const senderScore: SenderScoreIpResult =
    senderScoreOutcome.status === "fulfilled"
      ? senderScoreOutcome.value
      : {
          ip: target,
          reversedIp: reverseIpv4(target),
          reputation: {
            status: "could_not_check",
            score: null,
            summary: "Sender Score lookup failed",
            reason: formatDnsFailureReason(senderScoreOutcome.reason),
          },
          blocklist: {
            status: "could_not_check",
            summary: "Sender Score Blocklist lookup failed",
            reason: formatDnsFailureReason(senderScoreOutcome.reason),
          },
        };

  /** The reverse-DNS result, or a "could_not_check" entry if the lookup threw. */
  const reverseDns: ReverseDnsCheckResult =
    reverseDnsOutcome.status === "fulfilled"
      ? reverseDnsOutcome.value
      : {
          status: "could_not_check",
          ptrHostnames: [],
          forwardAddressesByHost: {},
          fcrdnsVerified: false,
          summary: "Reverse DNS lookup failed",
          reason: formatDnsFailureReason(reverseDnsOutcome.reason),
        };

  /** All of the checks performed for this IP address. */
  const ipChecks: IpChecksReport = {
    reversedIp: reverseIpv4(target),
    senderScore,
    reverseDns,
  };

  return {
    target,
    type: "ipv4",
    checkedAt,
    verdict: generateIpVerdict(target, ipChecks),
    ipChecks,
  };
}
