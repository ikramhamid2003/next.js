/**
 * Home page — the single-page UI of the Email Deliverability & Reputation Checker.
 *
 * A React client component ("use client") that takes a domain name or a public
 * IPv4 address from the user, POSTs it to /api/check, and renders the returned
 * DeliverabilityReport:
 *
 *   - a severity banner (clean / warning / critical) built from the report verdict;
 *   - Spamhaus DBL and SURBL blocklist cards;
 *   - the SPF and DMARC records, with the raw TXT values shown underneath;
 *   - the MX record table plus the IPv4 addresses each mail server resolves to;
 *   - Sender Score reputation and blocklist status for every resolved mail-server IP;
 *   - Reverse DNS (FCrDNS) details when the target was an IP address.
 *
 * The small presentational helpers used by those sections live in this file too:
 * StatusBadge (colour-coded check state), CheckDetailsBlock (summary, reason and
 * DNS return codes) and SenderScoreIpCard (score + blocklist for a single IP).
 *
 * All DNS work happens on the server; this file only talks to the JSON API.
 */

"use client";

import { FormEvent, useState } from "react";
import type {
  CheckResult,
  CheckStatus,
  DeliverabilityReport,
  SenderScoreIpResult,
} from "@/types/report";

/**
 * Quick-fill targets shown as clickable chips under the search field.
 *
 * Each entry stores the label shown on the chip and the kind of target it is,
 * so the UI can label them "Domain" or "IPv4".
 */
const EXAMPLE_CHIPS = [
  { label: "google.com", kind: "Domain" },
  { label: "github.com", kind: "Domain" },
  { label: "8.8.8.8", kind: "IPv4" },
  { label: "1.1.1.1", kind: "IPv4" },
];

/**
 * The small coloured pill that shows the state of one check.
 *
 * @param props.status       The status of the check ("clean", "listed" or "could_not_check").
 * @param props.listedLabel  The wording used when a problem was found ("Listed" or "Issue").
 */
function StatusBadge({
  status,
  listedLabel = "Listed",
}: {
  status: CheckStatus;
  listedLabel?: "Listed" | "Issue";
}) {
  if (status === "clean") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-2.5 py-0.5 text-xs font-semibold text-emerald-800">
        <span className="h-1.5 w-1.5 rounded-full bg-emerald-500" />
        Clean
      </span>
    );
  }
  if (status === "listed") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-rose-200 bg-rose-50 px-2.5 py-0.5 text-xs font-semibold text-rose-800">
        <span className="h-1.5 w-1.5 rounded-full bg-rose-500" />
        {listedLabel}
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-200 bg-amber-50 px-2.5 py-0.5 text-xs font-semibold text-amber-800">
      <span className="h-1.5 w-1.5 rounded-full bg-amber-500" />
      Could Not Check
    </span>
  );
}

/**
 * Renders the detail text of one check: the summary, the reason when the check
 * could not be completed, any extra details, and the raw DNS return codes.
 *
 * @param props.result The check result to render.
 */
function CheckDetailsBlock({ result }: { result: CheckResult }) {
  return (
    <div className="space-y-2 text-sm text-slate-700">
      <p>{result.summary}</p>
      {result.status === "could_not_check" && result.reason && (
        <p className="rounded-md border border-amber-200 bg-amber-50/70 px-3 py-2 text-xs text-amber-900">
          <span className="font-semibold">Reason:</span> {result.reason}
        </p>
      )}
      {result.details && (
        <p className="text-xs text-slate-600">{result.details}</p>
      )}
      {result.returnCodes && result.returnCodes.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 text-xs text-slate-600">
          <span className="font-medium">Return code(s):</span>
          {result.returnCodes.map((code) => (
            <code
              key={code}
              className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-slate-800"
            >
              {code}
            </code>
          ))}
        </div>
      )}
    </div>
  );
}

/**
 * Renders the Sender Score card for a single IP: its reputation score and its
 * blocklist status, side by side.
 *
 * @param props.entry The reputation and blocklist results for one IP.
 */
function SenderScoreIpCard({ entry }: { entry: SenderScoreIpResult }) {
  return (
    <div className="rounded-lg border border-slate-200 bg-slate-50/60 p-3.5">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2">
        <div className="flex items-center gap-2">
          <code className="font-mono text-sm font-semibold text-slate-900">
            {entry.ip}
          </code>
          <span className="text-xs text-slate-500">
            (reversed: <code className="font-mono">{entry.reversedIp}</code>)
          </span>
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <div className="rounded-md border border-slate-200 bg-white p-3">
          <div className="mb-2 flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              Reputation Score
            </span>
            <StatusBadge status={entry.reputation.status} listedLabel="Issue" />
          </div>
          {entry.reputation.score !== null && (
            <div className="mb-1.5 flex items-baseline gap-1">
              <span className="text-2xl font-bold text-slate-900">
                {entry.reputation.score}
              </span>
              <span className="text-xs text-slate-500">/ 100</span>
            </div>
          )}
          <CheckDetailsBlock result={entry.reputation} />
        </div>

        <div className="rounded-md border border-slate-200 bg-white p-3">
          <div className="mb-2 flex items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wide text-slate-500">
              Sender Score Blocklist
            </span>
            <StatusBadge status={entry.blocklist.status} listedLabel="Listed" />
          </div>
          <CheckDetailsBlock result={entry.blocklist} />
        </div>
      </div>
    </div>
  );
}

/**
 * The home page component.
 *
 * Owns the whole client-side state of the checker: the text in the search
 * field, whether a request is in flight, the last error, and the last report.
 * It calls the /api/check endpoint and renders whatever comes back.
 */
export default function HomePage() {
  /** The raw text the user has typed into the search field. */
  const [input, setInput] = useState("");
  /** True while a check is in flight, so the form and chips can be disabled. */
  const [loading, setLoading] = useState(false);
  /** The message to show when the last request failed, or null when there is none. */
  const [error, setError] = useState<string | null>(null);
  /** The report from the last successful check, or null when nothing has been checked yet. */
  const [report, setReport] = useState<DeliverabilityReport | null>(null);

  /**
   * Runs a deliverability check and stores the outcome in the page state.
   *
   * On a non-OK response the error message is shown and the previous report is
   * cleared; on success the report is stored and any earlier error is removed.
   *
   * @param targetInput The domain name or IPv4 address to check.
   */
  async function runCheck(targetInput: string) {
    setLoading(true);
    setError(null);

    try {
      /** The HTTP response from the check endpoint. */
      const response = await fetch("/api/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ input: targetInput }),
      });

      /** The parsed response body: either a report or an { error } object. */
      const data = await response.json();
      if (!response.ok) {
        setReport(null);
        setError(
          typeof data?.error === "string"
            ? data.error
            : "Validation or lookup failed."
        );
        return;
      }

      setReport(data as DeliverabilityReport);
    } catch {
      setReport(null);
      setError("Network error while reaching /api/check. Please try again.");
    } finally {
      setLoading(false);
    }
  }

  /**
   * Handles submitting the search form.
   *
   * @param e The submit event; its default action is prevented so the page does not reload.
   */
  function handleSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    void runCheck(input);
  }

  /**
   * Handles clicking one of the example chips: fills the field and runs the
   * check straight away.
   *
   * @param value The target to check, taken from the chip.
   */
  function handleChipClick(value: string) {
    setInput(value);
    void runCheck(value);
  }

  /** The colour scheme of the verdict banner, chosen from the report severity. */
  const verdictBannerStyles =
    report?.verdict.severity === "critical"
      ? "border-rose-300 bg-rose-50 text-rose-950"
      : report?.verdict.severity === "warning"
        ? "border-amber-300 bg-amber-50 text-amber-950"
        : "border-emerald-300 bg-emerald-50 text-emerald-950";

  return (
    <main className="mx-auto max-w-4xl px-4 py-10 sm:px-6 lg:px-8">
      <header className="mb-8">
        <div className="inline-flex items-center gap-2 rounded-full border border-slate-200 bg-white px-3 py-1 text-xs font-medium text-slate-600 shadow-2xs">
          Live DNS &amp; DNSBL Diagnostics
        </div>
        <h1 className="mt-3 text-3xl font-bold tracking-tight text-slate-900 sm:text-4xl">
          Email Deliverability &amp; Reputation Checker
        </h1>
        <p className="mt-2 max-w-2xl text-sm text-slate-600 sm:text-base">
          Inspect MX records, SPF, DMARC, domain blocklists (Spamhaus DBL &amp;
          SURBL), Forward-Confirmed Reverse DNS, and Sender Score reputation for
          any domain or public IPv4 address.
        </p>
      </header>

      <section className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs sm:p-6">
        <form onSubmit={handleSubmit} className="flex flex-col gap-3 sm:flex-row">
          <label htmlFor="target-input" className="sr-only">
            Domain name or public IPv4 address
          </label>
          <input
            id="target-input"
            type="text"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            placeholder="Enter a domain (e.g. example.com) or public IPv4 (e.g. 8.8.8.8)"
            className="w-full rounded-xl border border-slate-300 bg-slate-50 px-4 py-3 text-sm text-slate-900 placeholder-slate-400 outline-none transition focus:border-slate-900 focus:bg-white focus:ring-2 focus:ring-slate-900/10"
            autoComplete="off"
            spellCheck={false}
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex shrink-0 items-center justify-center gap-2 rounded-xl bg-slate-900 px-6 py-3 text-sm font-semibold text-white transition hover:bg-slate-800 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {loading && (
              <svg
                className="h-4 w-4 animate-spin"
                viewBox="0 0 24 24"
                fill="none"
                aria-hidden="true"
              >
                <circle
                  className="opacity-25"
                  cx="12"
                  cy="12"
                  r="10"
                  stroke="currentColor"
                  strokeWidth="4"
                />
                <path
                  className="opacity-75"
                  fill="currentColor"
                  d="M4 12a8 8 0 018-8v4a4 4 0 00-4 4H4z"
                />
              </svg>
            )}
            {loading ? "Checking..." : "Run Check"}
          </button>
        </form>

        <div className="mt-3 flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-slate-500">Examples:</span>
          {EXAMPLE_CHIPS.map((chip) => (
            <button
              key={chip.label}
              type="button"
              disabled={loading}
              onClick={() => handleChipClick(chip.label)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs font-medium text-slate-700 transition hover:border-slate-300 hover:bg-slate-100 disabled:opacity-50"
            >
              <span className="font-mono">{chip.label}</span>
              <span className="rounded bg-slate-200/70 px-1 py-0.2 text-[10px] text-slate-600">
                {chip.kind}
              </span>
            </button>
          ))}
        </div>

        {error && (
          <div
            role="alert"
            className="mt-4 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-800"
          >
            <span className="font-semibold">Validation error: </span>
            {error}
          </div>
        )}
      </section>

      {report && (
        <section className="mt-8 space-y-6">
          {/* Verdict Banner */}
          <div
            className={`rounded-2xl border p-5 shadow-xs sm:p-6 ${verdictBannerStyles}`}
          >
            <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded-md bg-white/80 px-2.5 py-0.5 text-xs font-bold uppercase tracking-wider text-slate-900 ring-1 ring-black/10">
                  {report.type === "domain" ? "Domain" : "IPv4"}
                </span>
                <code className="font-mono text-sm font-semibold">
                  {report.target}
                </code>
              </div>
              <span className="text-xs opacity-75">
                Checked {new Date(report.checkedAt).toLocaleString()}
              </span>
            </div>
            <p className="text-base font-semibold leading-relaxed sm:text-lg">
              {report.verdict.headline}
            </p>
          </div>

          {/* Domain Report Cards */}
          {report.domainChecks && (
            <div className="space-y-5">
              {/* Blocklists */}
              <div className="grid gap-5 md:grid-cols-2">
                <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                  <div className="mb-3 flex items-center justify-between gap-2">
                    <h2 className="text-base font-semibold text-slate-900">
                      Spamhaus DBL
                    </h2>
                    <StatusBadge
                      status={report.domainChecks.spamhausDbl.status}
                      listedLabel="Listed"
                    />
                  </div>
                  <CheckDetailsBlock result={report.domainChecks.spamhausDbl} />
                </div>

                <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                  <div className="mb-3 flex items-center justify-between gap-2">
                    <h2 className="text-base font-semibold text-slate-900">
                      SURBL
                    </h2>
                    <StatusBadge
                      status={report.domainChecks.surbl.status}
                      listedLabel="Listed"
                    />
                  </div>
                  <CheckDetailsBlock result={report.domainChecks.surbl} />
                </div>
              </div>

              {/* SPF & DMARC */}
              <div className="grid gap-5 md:grid-cols-2">
                <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                  <div className="mb-3 flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <h2 className="text-base font-semibold text-slate-900">
                        SPF Record
                      </h2>
                      <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700">
                        {report.domainChecks.spf.qualifier}
                      </span>
                    </div>
                    <StatusBadge
                      status={report.domainChecks.spf.status}
                      listedLabel="Issue"
                    />
                  </div>
                  <CheckDetailsBlock result={report.domainChecks.spf} />
                  <div className="mt-3">
                    <p className="mb-1 text-xs font-medium uppercase tracking-wide text-slate-500">
                      Raw TXT Record
                    </p>
                    {report.domainChecks.spf.allRecords.length > 0 ? (
                      <div className="space-y-1.5">
                        {report.domainChecks.spf.allRecords.map((rec, i) => (
                          <pre
                            key={i}
                            className="overflow-x-auto rounded-lg border border-slate-200 bg-slate-950 p-3 font-mono text-xs text-slate-100"
                          >
                            {rec}
                          </pre>
                        ))}
                      </div>
                    ) : (
                      <pre className="rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-500">
                        (none)
                      </pre>
                    )}
                  </div>
                </div>

                <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                  <div className="mb-3 flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <h2 className="text-base font-semibold text-slate-900">
                        DMARC Record
                      </h2>
                      <span className="rounded bg-slate-100 px-2 py-0.5 font-mono text-xs text-slate-700">
                        p={report.domainChecks.dmarc.policy}
                      </span>
                    </div>
                    <StatusBadge
                      status={report.domainChecks.dmarc.status}
                      listedLabel="Issue"
                    />
                  </div>
                  <CheckDetailsBlock result={report.domainChecks.dmarc} />
                  <div className="mt-3">
                    <p className="mb-1 text-xs font-medium uppercase tracking-wide text-slate-500">
                      Raw TXT Record (_dmarc.{report.target})
                    </p>
                    {report.domainChecks.dmarc.allRecords.length > 0 ? (
                      <div className="space-y-1.5">
                        {report.domainChecks.dmarc.allRecords.map((rec, i) => (
                          <pre
                            key={i}
                            className="overflow-x-auto rounded-lg border border-slate-200 bg-slate-950 p-3 font-mono text-xs text-slate-100"
                          >
                            {rec}
                          </pre>
                        ))}
                      </div>
                    ) : (
                      <pre className="rounded-lg border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-500">
                        (none)
                      </pre>
                    )}
                  </div>
                </div>
              </div>

              {/* MX Records */}
              <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                <div className="mb-3 flex items-center justify-between gap-2">
                  <h2 className="text-base font-semibold text-slate-900">
                    MX Records &amp; Resolved Mail Server IPs
                  </h2>
                  <StatusBadge
                    status={report.domainChecks.mx.status}
                    listedLabel="Issue"
                  />
                </div>
                <CheckDetailsBlock result={report.domainChecks.mx} />

                {report.domainChecks.mx.records.length > 0 && (
                  <div className="mt-4 overflow-x-auto rounded-xl border border-slate-200">
                    <table className="w-full border-collapse text-left text-xs">
                      <thead className="bg-slate-50 text-slate-600">
                        <tr>
                          <th className="px-3 py-2 font-semibold">Priority</th>
                          <th className="px-3 py-2 font-semibold">MX Target</th>
                          <th className="px-3 py-2 font-semibold">
                            Resolved IPv4 Addresses
                          </th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 bg-white">
                        {report.domainChecks.mx.records.map((mx) => (
                          <tr key={`${mx.priority}-${mx.exchange}`}>
                            <td className="px-3 py-2 font-mono text-slate-700">
                              {mx.priority}
                            </td>
                            <td className="px-3 py-2 font-mono text-slate-900">
                              {mx.exchange}
                            </td>
                            <td className="px-3 py-2 font-mono text-slate-700">
                              {mx.addresses.length > 0 ? (
                                mx.addresses.join(", ")
                              ) : (
                                <span className="text-rose-600">
                                  {mx.lookupError ?? "No A records"}
                                </span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>

              {/* Sender Score for Resolved MX IPs */}
              <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                <h2 className="mb-3 text-base font-semibold text-slate-900">
                  Mail Server IP Reputation (Sender Score)
                </h2>
                {report.domainChecks.senderScores.length > 0 ? (
                  <div className="space-y-3">
                    {report.domainChecks.senderScores.map((entry) => (
                      <SenderScoreIpCard key={entry.ip} entry={entry} />
                    ))}
                  </div>
                ) : (
                  <p className="text-sm text-slate-600">
                    No resolved mail server IPv4 addresses were available to
                    query on Sender Score.
                  </p>
                )}
              </div>
            </div>
          )}

          {/* IPv4 Report Cards */}
          {report.ipChecks && (
            <div className="space-y-5">
              <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                <div className="mb-3 flex items-center justify-between gap-2">
                  <h2 className="text-base font-semibold text-slate-900">
                    Reverse DNS (FCrDNS)
                  </h2>
                  <StatusBadge
                    status={report.ipChecks.reverseDns.status}
                    listedLabel="Issue"
                  />
                </div>
                <CheckDetailsBlock result={report.ipChecks.reverseDns} />

                <div className="mt-4 grid gap-3 sm:grid-cols-2">
                  <div>
                    <p className="mb-1 text-xs font-medium uppercase tracking-wide text-slate-500">
                      PTR Hostname(s)
                    </p>
                    <pre className="overflow-x-auto rounded-lg border border-slate-200 bg-slate-950 p-3 font-mono text-xs text-slate-100">
                      {report.ipChecks.reverseDns.ptrHostnames.length > 0
                        ? report.ipChecks.reverseDns.ptrHostnames.join("\n")
                        : "(none)"}
                    </pre>
                  </div>
                  <div>
                    <p className="mb-1 text-xs font-medium uppercase tracking-wide text-slate-500">
                      Forward A Record Verification
                    </p>
                    <pre className="overflow-x-auto rounded-lg border border-slate-200 bg-slate-950 p-3 font-mono text-xs text-slate-100">
                      {Object.keys(
                        report.ipChecks.reverseDns.forwardAddressesByHost
                      ).length > 0
                        ? Object.entries(
                            report.ipChecks.reverseDns.forwardAddressesByHost
                          )
                            .map(
                              ([host, ips]) =>
                                `${host} -> ${ips.length > 0 ? ips.join(", ") : "(no A record)"}`
                            )
                            .join("\n")
                        : "(not available)"}
                    </pre>
                  </div>
                </div>
              </div>

              <div className="rounded-2xl border border-slate-200 bg-white p-5 shadow-xs">
                <h2 className="mb-3 text-base font-semibold text-slate-900">
                  Sender Score Reputation &amp; Blocklist
                </h2>
                <SenderScoreIpCard entry={report.ipChecks.senderScore} />
              </div>
            </div>
          )}
        </section>
      )}
    </main>
  );
}
