import { describe, expect, it } from "vitest";
import {
  classifyDnsblResponse,
  classifySenderScoreReputation,
  generateDomainVerdict,
  generateIpVerdict,
  parseDmarcRecords,
  parseSpfRecords,
  reverseIpv4,
} from "@/lib/dns-checks";
import { validateInput } from "@/lib/validation";
import type { DomainChecksReport, IpChecksReport } from "@/types/report";

describe("validateInput", () => {
  it("normalizes whitespace, protocol prefixes, and trailing dots", () => {
    expect(validateInput("  HTTPS://Example.COM./  ")).toEqual({
      ok: true,
      value: "example.com",
      type: "domain",
    });
    expect(validateInput("http://8.8.8.8/")).toEqual({
      ok: true,
      value: "8.8.8.8",
      type: "ipv4",
    });
  });

  it("rejects IPv6 addresses with a clear error message", () => {
    for (const ipv6 of ["::1", "2001:4860:4860::8888", "[fe80::1]"]) {
      const res = validateInput(ipv6);
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error).toContain("IPv6 addresses are not supported");
      }
    }
  });

  it("rejects all reserved, private, loopback, CGNAT, and multicast IPv4 ranges", () => {
    const reservedIps = [
      "0.0.0.1",
      "10.0.0.5",
      "100.64.0.1",
      "127.0.0.1",
      "169.254.1.1",
      "172.16.0.1",
      "172.31.255.254",
      "192.0.0.1",
      "192.0.2.10",
      "192.168.1.1",
      "198.18.0.1",
      "198.51.100.1",
      "203.0.113.5",
      "224.0.0.1",
      "240.0.0.1",
      "255.255.255.255",
    ];

    for (const ip of reservedIps) {
      const res = validateInput(ip);
      expect(res.ok, `Expected ${ip} to be rejected`).toBe(false);
    }
  });

  it("accepts public IPv4 addresses", () => {
    expect(validateInput("8.8.8.8")).toEqual({
      ok: true,
      value: "8.8.8.8",
      type: "ipv4",
    });
    expect(validateInput("172.32.0.1")).toEqual({
      ok: true,
      value: "172.32.0.1",
      type: "ipv4",
    });
    expect(validateInput("100.128.0.1")).toEqual({
      ok: true,
      value: "100.128.0.1",
      type: "ipv4",
    });
  });

  it("validates FQDNs and rejects malformed domains or URLs with paths", () => {
    expect(validateInput("sub.mail-server.example.co.uk")).toEqual({
      ok: true,
      value: "sub.mail-server.example.co.uk",
      type: "domain",
    });
    expect(validateInput("xn--bcher-kva.example")).toEqual({
      ok: true,
      value: "xn--bcher-kva.example",
      type: "domain",
    });
    expect(validateInput("localhost").ok).toBe(false);
    expect(validateInput("example.com/path").ok).toBe(false);
    expect(validateInput("bad domain.com").ok).toBe(false);
    expect(validateInput("999.1.1.1").ok).toBe(false);
  });
});

describe("SPF and DMARC parsing", () => {
  it("parses valid SPF records and qualifiers", () => {
    const hardFail = parseSpfRecords(["v=spf1 include:_spf.google.com -all"]);
    expect(hardFail.status).toBe("clean");
    expect(hardFail.valid).toBe(true);
    expect(hardFail.qualifier).toBe("-all");

    const softFail = parseSpfRecords(["v=spf1 mx ~all"]);
    expect(softFail.status).toBe("clean");
    expect(softFail.qualifier).toBe("~all");
  });

  it("flags missing, duplicate, malformed, or permissive SPF records", () => {
    expect(parseSpfRecords([]).status).toBe("listed");
    expect(
      parseSpfRecords(["v=spf1 -all", "v=spf1 include:a.com -all"]).valid
    ).toBe(false);
    expect(parseSpfRecords(["v=spf1 ip4:not-an-ip -all"]).valid).toBe(false);

    const plusAll = parseSpfRecords(["v=spf1 +all"]);
    expect(plusAll.status).toBe("listed");
    expect(plusAll.qualifier).toBe("+all");

    const neutralAll = parseSpfRecords(["v=spf1 ?all"]);
    expect(neutralAll.status).toBe("listed");
    expect(neutralAll.qualifier).toBe("?all");
  });

  it("parses DMARC policies accurately", () => {
    const reject = parseDmarcRecords([
      "v=DMARC1; p=reject; rua=mailto:dmarc@example.com",
    ]);
    expect(reject.status).toBe("clean");
    expect(reject.policy).toBe("reject");

    const none = parseDmarcRecords(["v=DMARC1; p=none;"]);
    expect(none.status).toBe("listed");
    expect(none.policy).toBe("none");

    const missing = parseDmarcRecords([]);
    expect(missing.status).toBe("listed");
    expect(missing.policy).toBe("missing");
  });
});

describe("DNSBL & Sender Score classification", () => {
  it("never classifies 127.255.255.254 or 127.255.255.255 as clean", () => {
    const refused1 = classifyDnsblResponse("SURBL", ["127.255.255.254"]);
    expect(refused1.status).toBe("could_not_check");
    expect(refused1.reason).toContain("refused");

    const refused2 = classifyDnsblResponse("Sender Score Blocklist", [
      "127.255.255.255",
    ]);
    expect(refused2.status).toBe("could_not_check");

    const repRefused = classifySenderScoreReputation(["127.255.255.255"]);
    expect(repRefused.status).toBe("could_not_check");
    expect(repRefused.score).toBeNull();
  });

  it("extracts Sender Score and listing codes properly", () => {
    expect(reverseIpv4("1.2.3.4")).toBe("4.3.2.1");

    const high = classifySenderScoreReputation(["127.0.4.92"]);
    expect(high.status).toBe("clean");
    expect(high.score).toBe(92);

    const low = classifySenderScoreReputation(["127.0.4.55"]);
    expect(low.status).toBe("listed");
    expect(low.score).toBe(55);

    const listed = classifyDnsblResponse("Sender Score Blocklist", [
      "127.0.0.2",
    ]);
    expect(listed.status).toBe("listed");
    expect(listed.returnCodes).toEqual(["127.0.0.2"]);
  });
});

describe("Verdict prioritization", () => {
  const baseDomainChecks = (): DomainChecksReport => ({
    mx: {
      status: "clean",
      records: [{ exchange: "mx.example.com", priority: 10, addresses: ["1.2.3.4"] }],
      resolvedIps: ["1.2.3.4"],
      summary: "OK",
    },
    spamhausDbl: { status: "clean", summary: "OK" },
    surbl: { status: "clean", summary: "OK" },
    senderScores: [
      {
        ip: "1.2.3.4",
        reversedIp: "4.3.2.1",
        reputation: { status: "clean", score: 95, summary: "95/100" },
        blocklist: { status: "clean", summary: "OK" },
      },
    ],
    spf: {
      status: "clean",
      found: true,
      valid: true,
      rawRecord: "v=spf1 -all",
      allRecords: ["v=spf1 -all"],
      qualifier: "-all",
      summary: "OK",
    },
    dmarc: {
      status: "clean",
      found: true,
      valid: true,
      rawRecord: "v=DMARC1; p=reject",
      allRecords: ["v=DMARC1; p=reject"],
      policy: "reject",
      summary: "OK",
    },
  });

  it("prioritizes blocklists over MX, SPF, DMARC, and low Sender Score", () => {
    const checks = baseDomainChecks();
    checks.mx.status = "listed";
    checks.mx.records = [];
    checks.surbl.status = "listed";

    const verdict = generateDomainVerdict(checks);
    expect(verdict.severity).toBe("critical");
    expect(verdict.headline).toContain("SURBL");
  });

  it("mentions incomplete checks when passing cleanly", () => {
    const checks = baseDomainChecks();
    checks.spamhausDbl = {
      status: "could_not_check",
      summary: "Skipped",
      reason: "SPAMHAUS_DQS_KEY not configured",
    };

    const verdict = generateDomainVerdict(checks);
    expect(verdict.severity).toBe("clean");
    expect(verdict.headline).toContain("Spamhaus DBL");
  });

  it("prioritizes IPv4 blocklist over FCrDNS and low Sender Score", () => {
    const ipChecks: IpChecksReport = {
      reversedIp: "4.3.2.1",
      senderScore: {
        ip: "1.2.3.4",
        reversedIp: "4.3.2.1",
        reputation: { status: "listed", score: 40, summary: "Low" },
        blocklist: { status: "listed", summary: "Listed" },
      },
      reverseDns: {
        status: "listed",
        ptrHostnames: [],
        forwardAddressesByHost: {},
        fcrdnsVerified: false,
        summary: "No PTR",
      },
    };

    const verdict = generateIpVerdict("1.2.3.4", ipChecks);
    expect(verdict.severity).toBe("critical");
    expect(verdict.headline).toContain("Sender Score Blocklist");
  });
});
