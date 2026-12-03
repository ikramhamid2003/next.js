/**
 * POST /api/check — the backend endpoint behind the checker's form.
 *
 * Request body: { "input": "example.com" } or { "input": "8.8.8.8" }.
 *
 * Flow:
 *   1. parse the JSON body (400 if it is not valid JSON);
 *   2. validate the "input" field with validateInput() from lib/validation.ts,
 *      which normalises the value and rejects anything that is not a domain or a
 *      public IPv4 address (400 with the reason on failure);
 *   3. run the full DNS suite with runDeliverabilityCheck() from
 *      lib/dns-checks.ts and return the DeliverabilityReport as JSON (200);
 *   4. report an unexpected failure of the checks themselves as 500.
 *
 * The route is forced dynamic and pinned to the Node.js runtime because it
 * performs live DNS queries via node:dns.
 */

import { NextResponse } from "next/server";
import { runDeliverabilityCheck } from "@/lib/dns-checks";
import { validateInput } from "@/lib/validation";

/**
 * Forces this route to be rendered per request instead of being cached or
 * prerendered, because every call performs live DNS lookups.
 */
export const dynamic = "force-dynamic";
/**
 * Pins the route to the Node.js runtime, which is needed for the node:dns
 * resolver used by lib/dns-checks.ts.
 */
export const runtime = "nodejs";

/**
 * Handles a deliverability check request.
 *
 * @param request The incoming POST request; its JSON body must be
 *                { "input": "example.com" } or { "input": "8.8.8.8" }.
 * @returns 400 for invalid JSON or failed validation, 200 with the report,
 *          or 500 when the DNS checks themselves fail.
 */
export async function POST(request: Request) {
  /** The parsed JSON body, or undefined when the body could not be parsed. */
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { error: "Invalid JSON request body." },
      { status: 400 }
    );
  }

  /** The untrusted "input" field pulled out of the request body. */
  const rawInput =
    body && typeof body === "object" && "input" in body
      ? (body as { input: unknown }).input
      : undefined;

  /** The validation outcome: either the normalised target or a user-facing error. */
  const validation = validateInput(rawInput);
  if (!validation.ok) {
    return NextResponse.json({ error: validation.error }, { status: 400 });
  }

  try {
    /** The full report produced by the DNS checks. */
    const report = await runDeliverabilityCheck(
      validation.value,
      validation.type
    );
    return NextResponse.json(report, { status: 200 });
  } catch (err) {
    /** The error text shown to the caller when the checks fail unexpectedly. */
    const message =
      err instanceof Error
        ? err.message
        : "Unexpected server error during DNS checks.";
    return NextResponse.json(
      { error: `Deliverability check failed: ${message}` },
      { status: 500 }
    );
  }
}
