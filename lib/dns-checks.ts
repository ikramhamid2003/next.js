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

const DNS_QUERY_TIMEOUT_MS = 12000;

export class DnsTimeoutError extends Error {
  readonly code = "ETIMEOUT";

  constructor(label: string, timeoutMs: number) {
    super(`DNS query timed out after ${timeoutMs}ms (${label})`);
    this.name = "DnsTimeoutError";
  }
}

export function withTimeout<T>(
  promise: Promise<T>,
  timeoutMs: number,
  label: string
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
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

function getDnsErrorCode(err: unknown): string | undefined {
  if (err && typeof err === "object" && "code" in err) {
    const code = (err as { code?: unknown }).code;
    if (typeof code === "string") return code;
  }
  return undefined;
}

function formatDnsFailureReason(err: unknown): string {
  const code = getDnsErrorCode(err);
  if (code === "ETIMEOUT") return "DNS query timed out";
  if (code === "ESERVFAIL") return "DNS server failure (SERVFAIL)";
  if (code === "EREFUSED" || code === "ECONNREFUSED") {
    return "DNS query refused by resolver or provider";
  }
  if (err instanceof Error) return err.message;
  return "Unknown DNS lookup error";
}

function isNotFoundDnsError(err: unknown): boolean {
  const code = getDnsErrorCode(err);
  return code === "ENOTFOUND" || code === "ENODATA";
}

export function isRefusedDnsblIp(ip: string): boolean {
  return ip === "127.255.255.254" || ip === "127.255.255.255" || ip.startsWith("127.255.255.");
}

export const BLOCKED_ACCESS_DNSBL_IP = "127.0.0.1";

/**
 * Some DNSBL providers (SURBL in particular) answer 127.0.0.1 to signal that the
 * querying resolver/client IP itself is blocked, not that the target is listed.
 * SURBL never sets the 2^0 bit of its multi listmask (its all-bits testpoint is
 * 127.0.0.254), so 127.0.0.1 can never be a genuine SURBL listing code.
 */
export function isBlockedAccessDnsblIp(ip: string): boolean {
  return ip === BLOCKED_ACCESS_DNSBL_IP;
}

export function reverseIpv4(ip: string): string {
  return ip.split(".").reverse().join(".");
}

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

function describeSpamhausDblCodes(codes: string[]): string {
  return codes
    .map((code) => {
      const meaning = SPAMHAUS_DBL_CODES[code];
      return meaning ? `${code} (${meaning})` : code;
    })
    .join(", ");
}

export function describeSurblCodes(codes: string[]): string {
  const labels: string[] = [];
  for (const code of codes) {
    const parts = code.split(".");
    const lastOctet = Number(parts[3]);
    if (!Number.isInteger(lastOctet)) {
      labels.push(code);
      continue;
    }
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

export function classifyDnsblResponse(
  providerName: string,
  addresses: string[],
  describeCodes?: (codes: string[]) => string
): CheckResult {
  const blocked = addresses.filter(isBlockedAccessDnsblIp);
  if (blocked.length > 0) {
    return {
      status: "could_not_check",
      summary: `${providerName} query could not be completed`,
      reason: `Access blocked by provider [${blocked.join(", ")}] — this resolver/client IP is blocked from querying the list (SURBL returns 127.0.0.1 in this case, e.g. when its free usage policy is exceeded)`,
      returnCodes: blocked,
    };
  }

  const refused = addresses.filter(isRefusedDnsblIp);
  if (refused.length > 0) {
    return {
      status: "could_not_check",
      summary: `${providerName} query could not be completed`,
      reason: `Query refused by provider (rate limit or invalid/missing key) [${refused.join(", ")}]`,
      returnCodes: refused,
    };
  }

  const listingCodes = addresses.filter((ip) => ip.startsWith("127."));
  if (listingCodes.length > 0) {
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

  const queryHost = `${domain}.${dqsKey}.dbl.dq.spamhaus.net`;
  try {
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

export async function checkSurbl(
  domain: string,
  resolver: Resolver
): Promise<CheckResult> {
  const queryHost = `${domain}.multi.surbl.org`;
  try {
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

export function classifySenderScoreReputation(
  addresses: string[]
): SenderScoreIpResult["reputation"] {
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
    const match = /^127\.0\.4\.(\d{1,3})$/.exec(addr);
    if (match) {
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

export async function checkSenderScoreForIp(
  ip: string,
  resolver: Resolver
): Promise<SenderScoreIpResult> {
  const reversedIp = reverseIpv4(ip);
  const reputationHost = `${reversedIp}.score.senderscore.com`;
  const blocklistHost = `${reversedIp}.bl.score.senderscore.com`;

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

export function parseSpfRecords(txtRecords: string[]): SpfCheckResult {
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

  const rawRecord = spfRecords[0].trim();
  const tokens = rawRecord.split(/\s+/);
  const terms = tokens.slice(1);

  let valid = true;
  let qualifier: SpfQualifier = "missing";
  let hasRedirect = false;

  for (const term of terms) {
    const matchesPattern = VALID_SPF_TOKEN_PATTERNS.some((re) => re.test(term));
    if (!matchesPattern) {
      valid = false;
    }

    const allMatch = /^([+\-~?])?all$/i.exec(term);
    if (allMatch) {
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

export async function checkSpf(
  domain: string,
  resolver: Resolver
): Promise<SpfCheckResult> {
  try {
    const chunks = await withTimeout(
      resolver.resolveTxt(domain),
      DNS_QUERY_TIMEOUT_MS,
      `SPF (${domain})`
    );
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

export function parseDmarcRecords(txtRecords: string[]): DmarcCheckResult {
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

  const rawRecord = dmarcRecords[0].trim();
  const tags = rawRecord
    .split(";")
    .map((part) => part.trim())
    .filter(Boolean);

  let policy: DmarcPolicy = "missing";
  let invalidPolicyValue: string | null = null;

  for (const tag of tags) {
    const eqIndex = tag.indexOf("=");
    if (eqIndex <= 0) continue;
    const key = tag.slice(0, eqIndex).trim().toLowerCase();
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

export async function checkDmarc(
  domain: string,
  resolver: Resolver
): Promise<DmarcCheckResult> {
  try {
    const chunks = await withTimeout(
      resolver.resolveTxt(`_dmarc.${domain}`),
      DNS_QUERY_TIMEOUT_MS,
      `DMARC (_dmarc.${domain})`
    );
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

export async function checkMx(
  domain: string,
  resolver: Resolver
): Promise<MxCheckResult> {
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

  const uniqueExchanges = Array.from(
    new Set(sorted.map((item) => item.exchange.toLowerCase().replace(/\.$/, "")))
  );

  const aOutcomes = await Promise.allSettled(
    uniqueExchanges.map((host) =>
      withTimeout(
        resolver.resolve4(host),
        DNS_QUERY_TIMEOUT_MS,
        `MX A (${host})`
      )
    )
  );

  const addressesByHost = new Map<string, string[]>();
  const errorsByHost = new Map<string, string>();
  let hadTransientFailure = false;

  uniqueExchanges.forEach((host, idx) => {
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

  const entries: MxRecordEntry[] = sorted.map((mx) => {
    const host = mx.exchange.toLowerCase().replace(/\.$/, "");
    return {
      exchange: host,
      priority: mx.priority,
      addresses: addressesByHost.get(host) ?? [],
      lookupError: errorsByHost.get(host),
    };
  });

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

export async function checkReverseDns(
  ip: string,
  resolver: Resolver
): Promise<ReverseDnsCheckResult> {
  let ptrHostnames: string[];
  try {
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

  const forwardOutcomes = await Promise.allSettled(
    ptrHostnames.map((host) =>
      withTimeout(
        resolver.resolve4(host),
        DNS_QUERY_TIMEOUT_MS,
        `Forward A (${host})`
      )
    )
  );

  const forwardAddressesByHost: Record<string, string[]> = {};
  let hadTransientFailure = false;
  let fcrdnsVerified = false;

  ptrHostnames.forEach((host, idx) => {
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

export function generateDomainVerdict(checks: DomainChecksReport): VerdictResult {
  // 1. Active blocklist listings (highest priority)
  const listedProviders: string[] = [];
  if (checks.spamhausDbl.status === "listed") {
    listedProviders.push("Spamhaus DBL");
  }
  if (checks.surbl.status === "listed") {
    listedProviders.push("SURBL");
  }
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
  const lowScoreIps = checks.senderScores.filter(
    (entry) =>
      entry.reputation.status === "listed" && entry.reputation.score !== null
  );
  if (lowScoreIps.length > 0) {
    const lowest = lowScoreIps.reduce((min, cur) =>
      (cur.reputation.score ?? 100) < (min.reputation.score ?? 100) ? cur : min
    );
    return {
      severity: "warning",
      headline: `Low Sender Score (${lowest.reputation.score}/100 on ${lowest.ip}) — investigate bounce rates, complaint volume, and sending authentication.`,
    };
  }

  // 6. Clean pass (noting any checks that could not be completed)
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

export function createResolver(): Resolver {
  const resolver = new Resolver({ timeout: 3500, tries: 1 });
  const customServers = process.env.DNS_SERVERS?.split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (customServers && customServers.length > 0) {
    resolver.setServers(customServers);
    return resolver;
  }

  const systemServers = resolver.getServers();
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

export async function runDeliverabilityCheck(
  target: string,
  type: "domain" | "ipv4"
): Promise<DeliverabilityReport> {
  const resolver = createResolver();
  const checkedAt = new Date().toISOString();

  if (type === "domain") {
    const [mxRes, dblRes, surblRes, spfRes, dmarcRes] =
      await Promise.allSettled([
        checkMx(target, resolver),
        checkSpamhausDbl(target, resolver),
        checkSurbl(target, resolver),
        checkSpf(target, resolver),
        checkDmarc(target, resolver),
      ]);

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

    const spamhausDbl: CheckResult =
      dblRes.status === "fulfilled"
        ? dblRes.value
        : {
            status: "could_not_check",
            summary: "Spamhaus DBL lookup failed",
            reason: formatDnsFailureReason(dblRes.reason),
          };

    const surbl: CheckResult =
      surblRes.status === "fulfilled"
        ? surblRes.value
        : {
            status: "could_not_check",
            summary: "SURBL lookup failed",
            reason: formatDnsFailureReason(surblRes.reason),
          };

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

    const senderScoreOutcomes = await Promise.allSettled(
      mx.resolvedIps.map((ip) => checkSenderScoreForIp(ip, resolver))
    );

    const senderScores: SenderScoreIpResult[] = mx.resolvedIps.map(
      (ip, idx) => {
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
  const [senderScoreOutcome, reverseDnsOutcome] = await Promise.allSettled([
    checkSenderScoreForIp(target, resolver),
    checkReverseDns(target, resolver),
  ]);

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
