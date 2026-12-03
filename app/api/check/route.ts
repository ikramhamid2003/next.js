import { NextResponse } from "next/server";
import { runDeliverabilityCheck } from "@/lib/dns-checks";
import { validateInput } from "@/lib/validation";

export const dynamic = "force-dynamic";
export const runtime = "nodejs";

export async function POST(request: Request) {
  let body: unknown;
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { error: "Invalid JSON request body." },
      { status: 400 }
    );
  }

  const rawInput =
    body && typeof body === "object" && "input" in body
      ? (body as { input: unknown }).input
      : undefined;

  const validation = validateInput(rawInput);
  if (!validation.ok) {
    return NextResponse.json({ error: validation.error }, { status: 400 });
  }

  try {
    const report = await runDeliverabilityCheck(
      validation.value,
      validation.type
    );
    return NextResponse.json(report, { status: 200 });
  } catch (err) {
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
