/**
 * Shared TypeScript types for the deliverability report payload.
 *
 * These interfaces describe both the JSON returned by app/api/check/route.ts
 * and the data rendered by the UI in app/page.tsx:
 *
 *   - CheckResult is the base shape of a single check (status, summary, plus
 *     optional reason, DNS return codes and extra details);
 *   - MxCheckResult, SpfCheckResult, DmarcCheckResult, ReverseDnsCheckResult
 *     and SenderScoreReputationResult extend it with the data specific to
 *     their own check;
 *   - DomainChecksReport groups the checks run for a domain and IpChecksReport
 *     the ones run for an IP; DeliverabilityReport is the top-level response,
 *     holding the verdict plus whichever of the two applies;
 *   - CheckRequestBody and ApiErrorResponse type the API request and its
 *     error responses.
 *
 * CheckStatus is deliberately three-valued - "clean", "listed" (a real problem
 * found) and "could_not_check" (the lookup itself failed) - so a provider
 * outage is never reported as a clean bill of health.
 */

/**
 * The kind of target a check was run against.
 *
 * "domain" runs the mail-infrastructure checks; "ipv4" runs the reputation and
 * reverse-DNS checks for a single sending server.
 */
export type InputType = "domain" | "ipv4";

/**
 * The outcome of a single check.
 *
 * - "clean" - the check ran and found no problem.
 * - "listed" - the check ran and found a real problem (listed, missing or invalid).
 * - "could_not_check" - the check could not be completed (timeout, provider
 *   refusal, blocked access), which says nothing about the target either way.
 */
export type CheckStatus = "clean" | "listed" | "could_not_check";

/**
 * The base result of one check: its status, a one-line summary, and whatever
 * extra information the check produced.
 */
export interface CheckResult {
  /** Whether the check passed, found a problem, or could not be completed. */
  status: CheckStatus;
  /** One-line description of the outcome, shown in the report card. */
  summary: string;
  /** Why the check could not be completed (only present for "could_not_check"). */
  reason?: string;
  /** The raw DNS return codes the provider answered with. */
  returnCodes?: string[];
  /** Extra explanation of a completed check, e.g. what a listing code means. */
  details?: string;
}

/**
 * One MX record: a single mail exchanger and the addresses it resolves to.
 */
export interface MxRecordEntry {
  /** The mail-server hostname, lower-cased and without the trailing dot. */
  exchange: string;
  /** MX priority - a lower number is preferred. */
  priority: number;
  /** The IPv4 addresses this exchanger resolves to. */
  addresses: string[];
  /** Why the exchanger could not be resolved (empty when it resolved fine). */
  lookupError?: string;
}

/**
 * The result of the MX check for a domain.
 */
export interface MxCheckResult extends CheckResult {
  /** Every MX record published by the domain, ordered by priority. */
  records: MxRecordEntry[];
  /** Every distinct IPv4 address the mail servers resolve to. */
  resolvedIps: string[];
}

/**
 * The terminal qualifier of an SPF record.
 *
 * "-all" (hard fail) and "~all" (soft fail) are the secure endings; "+all" and
 * "?all" are permissive; "missing" means the record has no "all" mechanism.
 */
export type SpfQualifier = "-all" | "~all" | "?all" | "+all" | "missing";

/**
 * The result of the SPF check for a domain.
 */
export interface SpfCheckResult extends CheckResult {
  /** Whether an SPF record was found at all. */
  found: boolean;
  /** Whether the record parsed cleanly and is not permissive. */
  valid: boolean;
  /** The SPF record itself, or null when none was found. */
  rawRecord: string | null;
  /** Every SPF record found (more than one is an error in itself). */
  allRecords: string[];
  /** The terminal "all" qualifier of the record. */
  qualifier: SpfQualifier;
}

/**
 * The enforcement policy of a DMARC record.
 *
 * "reject" and "quarantine" enforce; "none" only monitors; "missing" means no
 * valid p= tag was found.
 */
export type DmarcPolicy = "reject" | "quarantine" | "none" | "missing";

/**
 * The result of the DMARC check for a domain.
 */
export interface DmarcCheckResult extends CheckResult {
  /** Whether a DMARC record was found at _dmarc at all. */
  found: boolean;
  /** Whether the record parsed cleanly. */
  valid: boolean;
  /** The DMARC record itself, or null when none was found. */
  rawRecord: string | null;
  /** Every DMARC record found (more than one is an error in itself). */
  allRecords: string[];
  /** The parsed p= policy. */
  policy: DmarcPolicy;
}

/**
 * The Sender Score reputation of one IP.
 *
 * The score is 0-100; anything below 70 counts as poor sending reputation.
 */
export interface SenderScoreReputationResult extends CheckResult {
  /** The reputation score 0-100, or null when it could not be read. */
  score: number | null;
}

/**
 * The Sender Score reputation and blocklist status of one IP address.
 */
export interface SenderScoreIpResult {
  /** The IP that was checked. */
  ip: string;
  /** The same IP in reversed DNSBL order (e.g. "4.3.2.1"). */
  reversedIp: string;
  /** The reputation score result. */
  reputation: SenderScoreReputationResult;
  /** The blocklist membership result. */
  blocklist: CheckResult;
}

/**
 * The result of the Reverse DNS (FCrDNS) check for an IP.
 */
export interface ReverseDnsCheckResult extends CheckResult {
  /** The PTR hostnames the IP resolves to. */
  ptrHostnames: string[];
  /** The forward-resolved addresses for each PTR hostname. */
  forwardAddressesByHost: Record<string, string[]>;
  /** True when a PTR hostname was confirmed to resolve back to the original IP. */
  fcrdnsVerified: boolean;
}

/**
 * The overall conclusion drawn from all of the checks.
 */
export interface VerdictResult {
  /** How serious the outcome is: "clean", "warning" or "critical". */
  severity: "clean" | "warning" | "critical";
  /** The sentence shown in the banner at the top of the report. */
  headline: string;
}

/**
 * Every check performed for a domain.
 */
export interface DomainChecksReport {
  /** The MX records and the mail-server IPs they resolve to. */
  mx: MxCheckResult;
  /** The Spamhaus Domain Block List result. */
  spamhausDbl: CheckResult;
  /** The SURBL result. */
  surbl: CheckResult;
  /** One entry per resolved mail-server IP. */
  senderScores: SenderScoreIpResult[];
  /** The SPF record result. */
  spf: SpfCheckResult;
  /** The DMARC record result. */
  dmarc: DmarcCheckResult;
}

/**
 * Every check performed for a single IPv4 address.
 */
export interface IpChecksReport {
  /** The checked IP in reversed DNSBL order. */
  reversedIp: string;
  /** The Sender Score reputation and blocklist status. */
  senderScore: SenderScoreIpResult;
  /** The Reverse DNS (FCrDNS) result. */
  reverseDns: ReverseDnsCheckResult;
}

/**
 * The complete report returned by the check endpoint.
 */
export interface DeliverabilityReport {
  /** The domain or IP that was checked. */
  target: string;
  /** Which kind of target it was. */
  type: InputType;
  /** ISO timestamp of when the check ran. */
  checkedAt: string;
  /** The overall conclusion, drawn from the checks below. */
  verdict: VerdictResult;
  /** Present when the target was a domain. */
  domainChecks?: DomainChecksReport;
  /** Present when the target was an IPv4 address. */
  ipChecks?: IpChecksReport;
}

/**
 * The body the check endpoint expects.
 */
export interface CheckRequestBody {
  /** The domain name or public IPv4 address to check. */
  input: string;
}

/**
 * The body the check endpoint returns when a request fails.
 */
export interface ApiErrorResponse {
  /** The message explaining what went wrong. */
  error: string;
}
