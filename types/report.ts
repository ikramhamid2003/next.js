export type InputType = "domain" | "ipv4";

export type CheckStatus = "clean" | "listed" | "could_not_check";

export interface CheckResult {
  status: CheckStatus;
  summary: string;
  reason?: string;
  returnCodes?: string[];
  details?: string;
}

export interface MxRecordEntry {
  exchange: string;
  priority: number;
  addresses: string[];
  lookupError?: string;
}

export interface MxCheckResult extends CheckResult {
  records: MxRecordEntry[];
  resolvedIps: string[];
}

export type SpfQualifier = "-all" | "~all" | "?all" | "+all" | "missing";

export interface SpfCheckResult extends CheckResult {
  found: boolean;
  valid: boolean;
  rawRecord: string | null;
  allRecords: string[];
  qualifier: SpfQualifier;
}

export type DmarcPolicy = "reject" | "quarantine" | "none" | "missing";

export interface DmarcCheckResult extends CheckResult {
  found: boolean;
  valid: boolean;
  rawRecord: string | null;
  allRecords: string[];
  policy: DmarcPolicy;
}

export interface SenderScoreReputationResult extends CheckResult {
  score: number | null;
}

export interface SenderScoreIpResult {
  ip: string;
  reversedIp: string;
  reputation: SenderScoreReputationResult;
  blocklist: CheckResult;
}

export interface ReverseDnsCheckResult extends CheckResult {
  ptrHostnames: string[];
  forwardAddressesByHost: Record<string, string[]>;
  fcrdnsVerified: boolean;
}

export interface VerdictResult {
  severity: "clean" | "warning" | "critical";
  headline: string;
}

export interface DomainChecksReport {
  mx: MxCheckResult;
  spamhausDbl: CheckResult;
  surbl: CheckResult;
  senderScores: SenderScoreIpResult[];
  spf: SpfCheckResult;
  dmarc: DmarcCheckResult;
}

export interface IpChecksReport {
  reversedIp: string;
  senderScore: SenderScoreIpResult;
  reverseDns: ReverseDnsCheckResult;
}

export interface DeliverabilityReport {
  target: string;
  type: InputType;
  checkedAt: string;
  verdict: VerdictResult;
  domainChecks?: DomainChecksReport;
  ipChecks?: IpChecksReport;
}

export interface CheckRequestBody {
  input: string;
}

export interface ApiErrorResponse {
  error: string;
}
