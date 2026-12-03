# Email Deliverability & Reputation Checker

A lightweight, database-free Next.js (App Router, TypeScript, Tailwind CSS) application that inspects email deliverability and sending reputation for a domain name or a public IPv4 address using live server-side DNS and DNSBL queries.

## Quickstart — one command, under 5 minutes

```bash
npm run quickstart
```

That single command runs `npm install` and then starts the Next.js dev server on [http://localhost:3000](http://localhost:3000) — there are no separate setup steps, and nothing else to copy or paste first.

**Requirements:** Node.js 18+ (20 or 22 recommended) and npm. TypeScript, Tailwind CSS and Vitest all arrive with `npm install`. A cold install takes 1–3 minutes; once dependencies are cached the app is ready in under a minute.

Stop the server with `Ctrl+C`.

### Optional: enable the Spamhaus DBL check

Spamhaus needs a free Data Query Service (DQS) key. Without one the app still runs and every other check works — Spamhaus DBL is simply reported as *Could Not Check*.

Create a `.env.local` file in the project root and paste your key into it:

```bash
printf 'SPAMHAUS_DQS_KEY=your_key_here\n' > .env.local
```

```powershell
"SPAMHAUS_DQS_KEY=your_key_here" | Set-Content .env.local
```

Get a key from [Spamhaus DQS](https://www.spamhaus.org/dbl/) — free for non-commercial, low-volume use. All env files are git-ignored.

### Manual setup

If you prefer to run the two steps yourself:

```bash
npm install
npm run dev
```

Then open [http://localhost:3000](http://localhost:3000).

## What it checks

**For a domain**

| Check | What it reports |
| :---- | :---- |
| Spamhaus DBL | Listed / clean / could not check, with the return code and its meaning |
| SURBL | Listed / clean / could not check, decoding the `multi.surbl.org` bitmask into the lists it belongs to |
| Sender Score | Reputation score (0–100) and blocklist result for every mail server IP from the MX records |
| SPF | Whether a record exists, whether it is valid, and the `all` policy (`-all`, `~all`, `?all`, `+all`, `missing`) |
| DMARC | Whether a record exists and its `p=` policy (`reject`, `quarantine`, `none`, `missing`) |
| MX | The records found, their priorities, and whether the hostnames resolve to IPv4 addresses |

**For a public IPv4 address**

| Check | What it reports |
| :---- | :---- |
| Sender Score | Reputation score (0–100) and blocklist result |
| Reverse DNS | The PTR hostname and whether it resolves back to the same IP (FCrDNS) |

Both report types show every check separately as **listed**, **clean**, or **could not check** (with the exact reason), and lead with one plain-English verdict line describing what is wrong and what to fix first.

## How it works

- **All DNS runs on the server.** The browser only calls `POST /api/check`; the client bundle contains no DNS code at all.
- **Checks run in parallel** with a per-query timeout, so one slow provider never blocks the report.
- **A refused query is never reported as clean.** Administrative codes (`127.255.255.254`, `127.255.255.255`) and SURBL's blocked-access code (`127.0.0.1`) are surfaced as *Could Not Check* with the reason attached.
- **Input is validated first:** a domain or a public IPv4 address only. IPv6, private, loopback, link-local, CGNAT, multicast and reserved ranges are rejected with a clear message.

## Environment variables

| Variable | Required | Purpose |
| :---- | :---- | :---- |
| `SPAMHAUS_DQS_KEY` | No | Spamhaus Data Query Service key. Without it Spamhaus DBL is skipped and reported as *Could Not Check*. |
| `DNS_SERVERS` | No | Comma-separated resolvers used for every lookup. Overrides the built-in fallback (`8.8.8.8`, then `1.1.1.1` — 1.1.1.1 answers `SERVFAIL` for `multi.surbl.org`, which turns a ~280 ms SURBL lookup into a ~4 s one). |
| `DNSBL_CACHE_TTL_SECONDS` | No | DNSBL answer cache TTL in seconds (default `300`, `0` disables caching). |

All env files are git-ignored. Next.js loads `.env`, `.env.local` and `.env.development.local` — any of them works.

## Rate Limits & Refused DNSBL Queries

- **Spamhaus DQS:** Requires a valid `SPAMHAUS_DQS_KEY` to query `<domain>.<key>.dbl.dq.spamhaus.net`. If the key is invalid, missing, or rate-limited, Spamhaus returns an administrative code (`127.255.255.254` or `127.255.255.255`). Queries from public or cloud-hosted resolvers are commonly refused with `127.255.255.254`.
- **SURBL:** Queries `<domain>.multi.surbl.org`. No key is needed for the free tier (organisations under 1,000 users or 250,000 messages a day). A listing answers `127.0.0.<bitmask>`; `127.0.0.1` means **your resolver/client IP is blocked**, not that the domain is listed, and is reported as *Could Not Check*.
- **Sender Score:** Queries `<d.c.b.a>.score.senderscore.com` (reputation score `0–100` via `127.0.4.X`) and `<d.c.b.a>.bl.score.senderscore.com` (blocklist). Anonymous access is limited to 10,000 queries per rolling 30 days, and a blocked or over-limit query returns `127.255.255.255`. High-volume or shared public DNS resolvers may also receive `127.255.255.255`, or `NXDOMAIN` when an IP has insufficient sending volume.

In all refused or rate-limited cases (`127.255.255.254` / `127.255.255.255`, `127.0.0.1`, `ETIMEOUT`, `ESERVFAIL`, `EREFUSED`), this app **never** reports the target as `Clean`—it explicitly marks the check as **Could Not Check** and displays the exact reason.

### Keeping query volume low

The providers above are free but quota-limited, so DNSBL answers are cached in-process for 5 minutes (`DNSBL_CACHE_TTL_SECONDS`; set it to `0` to disable caching). Only definitive answers and NXDOMAIN ("not listed") responses are cached — timeouts and other transient failures are always retried. The cache is per process, so a multi-instance deployment needs a shared cache.

## Scripts

| Command | What it does |
| :---- | :---- |
| `npm run quickstart` | Install dependencies and start the dev server — the one-command local setup |
| `npm run dev` | Start local development server |
| `npm run build` | Build for production |
| `npm run start` | Start production server |
| `npm run typecheck` | Run TypeScript compiler check |
| `npm test` | Run unit tests with Vitest |

> Run `npm run build` **before** `npm run dev` is started, not while it is running — both write to `.next/`, and a build over a live dev server leaves stale chunks behind.
