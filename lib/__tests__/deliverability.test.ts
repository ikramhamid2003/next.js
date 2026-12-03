import { Resolver } from "node:dns/promises";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { clearDnsblCache, resolve4Cached } from "@/lib/dns-cache";
import {
  checkSurbl,
  classifyDnsblResponse,
  classifySenderScoreReputation,
  describeSurblCodes,
  generateDomainVerdict,
  generateIpVerdict,
  isBlockedAccessDnsblIp,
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

describe("SURBL blocked-access handling", () => {
  beforeEach(() => {
    clearDnsblCache();
  });

  const fakeResolver = (result: string[] | Error) =>
    ({
      resolve4: async () => {
        if (result instanceof Error) throw result;
        return result;
      },
    }) as unknown as Resolver;

  const nxdomain = () =>
    Object.assign(new Error("query failed"), { code: "ENOTFOUND" });

  it("treats 127.0.0.1 as blocked access instead of a listing", () => {
    expect(isBlockedAccessDnsblIp("127.0.0.1")).toBe(true);
    expect(isBlockedAccessDnsblIp("127.0.0.2")).toBe(false);
    expect(isBlockedAccessDnsblIp("127.0.0.254")).toBe(false);

    const blocked = classifyDnsblResponse("SURBL", ["127.0.0.1"]);
    expect(blocked.status).toBe("could_not_check");
    expect(blocked.reason).toContain("blocked");
    expect(blocked.reason).toContain("127.0.0.1");
    expect(blocked.returnCodes).toEqual(["127.0.0.1"]);
    expect(blocked.summary).not.toContain("Listed");
    expect(blocked.details).toBeUndefined();
  });

  it("keeps genuine SURBL listing codes listed", () => {
    const listingCodes = [
      "127.0.0.2",
      "127.0.0.8",
      "127.0.0.16",
      "127.0.0.64",
      "127.0.0.128",
      "127.0.0.254",
    ];

    for (const code of listingCodes) {
      const listed = classifyDnsblResponse("SURBL", [code]);
      expect(listed.status, `Expected ${code} to be a listing`).toBe("listed");
      expect(listed.returnCodes).toEqual([code]);
    }
  });

  it("reports blocked access through checkSurbl", async () => {
    const result = await checkSurbl(
      "example.com",
      fakeResolver(["127.0.0.1"])
    );
    expect(result.status).toBe("could_not_check");
    expect(result.reason).toContain("blocked");
    expect(result.returnCodes).toEqual(["127.0.0.1"]);
  });

  it("still reports NXDOMAIN as clean (not listed)", async () => {
    const result = await checkSurbl("example.com", fakeResolver(nxdomain()));
    expect(result.status).toBe("clean");
    expect(result.summary).toContain("Not listed on SURBL");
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

  it("does not raise a critical verdict when SURBL access is blocked", () => {
    const checks = baseDomainChecks();
    checks.surbl = {
      status: "could_not_check",
      summary: "SURBL query could not be completed",
      reason: "Access blocked by provider [127.0.0.1]",
    };

    const verdict = generateDomainVerdict(checks);
    expect(verdict.severity).toBe("clean");
    expect(verdict.headline).toContain("could not verify: SURBL");
    expect(verdict.headline).not.toContain("Listed on SURBL");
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

describe("SURBL list decoding", () => {
  it("decodes every documented multi.surbl.org list bit", () => {
    expect(describeSurblCodes(["127.0.0.254"])).toBe(
      "127.0.0.254 (SpamCop (SC), Disposable mail (DM), Phishing (PH), Malware (MW), Click tracker (CT), Abuse (ABUSE), Cracked (CR))"
    );
  });

  it("decodes single-list codes and leaves non-loopback codes untouched", () => {
    expect(describeSurblCodes(["127.0.0.8"])).toBe("127.0.0.8 (Phishing (PH))");
    expect(describeSurblCodes(["127.0.0.16"])).toBe("127.0.0.16 (Malware (MW))");
    expect(describeSurblCodes(["127.0.0.64"])).toBe("127.0.0.64 (Abuse (ABUSE))");
    expect(describeSurblCodes(["192.0.2.1"])).toBe("192.0.2.1");
  });
});

describe("DNSBL lookup cache", () => {
  const countingResolver = (result: string[] | Error) => {
    let calls = 0;
    const resolver = {
      resolve4: async () => {
        calls += 1;
        if (result instanceof Error) throw result;
        return result;
      },
    } as unknown as Resolver;
    return { resolver, calls: () => calls };
  };

  const nxdomain = () =>
    Object.assign(new Error("query failed"), { code: "ENOTFOUND" });

  beforeEach(() => {
    clearDnsblCache();
  });

  it("serves repeated lookups from cache", async () => {
    const { resolver, calls } = countingResolver(["127.0.0.254"]);
    await expect(
      resolve4Cached("cached.multi.surbl.org", resolver)
    ).resolves.toEqual(["127.0.0.254"]);
    await expect(
      resolve4Cached("cached.multi.surbl.org", resolver)
    ).resolves.toEqual(["127.0.0.254"]);
    expect(calls()).toBe(1);
  });

  it("caches NXDOMAIN as not-listed instead of re-querying", async () => {
    const { resolver, calls } = countingResolver(nxdomain());
    await expect(
      resolve4Cached("missing.multi.surbl.org", resolver)
    ).rejects.toMatchObject({ code: "ENOTFOUND" });
    await expect(
      resolve4Cached("missing.multi.surbl.org", resolver)
    ).rejects.toMatchObject({ code: "ENOTFOUND" });
    expect(calls()).toBe(1);
  });

  it("never caches transient failures", async () => {
    const { resolver, calls } = countingResolver(
      Object.assign(new Error("server failure"), { code: "ESERVFAIL" })
    );
    await expect(
      resolve4Cached("flaky.multi.surbl.org", resolver)
    ).rejects.toMatchObject({ code: "ESERVFAIL" });
    await expect(
      resolve4Cached("flaky.multi.surbl.org", resolver)
    ).rejects.toMatchObject({ code: "ESERVFAIL" });
    expect(calls()).toBe(2);
  });

  it("re-queries once the ttl has expired", async () => {
    vi.useFakeTimers();
    try {
      const { resolver, calls } = countingResolver(["127.0.0.254"]);
      await resolve4Cached("expiring.multi.surbl.org", resolver, 60);
      await resolve4Cached("expiring.multi.surbl.org", resolver, 60);
      expect(calls()).toBe(1);

      vi.advanceTimersByTime(61 * 1000);
      await resolve4Cached("expiring.multi.surbl.org", resolver, 60);
      expect(calls()).toBe(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it("disables caching entirely when the ttl is zero", async () => {
    const { resolver, calls } = countingResolver(["127.0.0.254"]);
    await resolve4Cached("uncached.multi.surbl.org", resolver, 0);
    await resolve4Cached("uncached.multi.surbl.org", resolver, 0);
    expect(calls()).toBe(2);
  });
});
