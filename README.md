# Email Deliverability & Reputation Checker

A lightweight, database-free Next.js (App Router, TypeScript, Tailwind CSS) application that inspects email deliverability and sending reputation for a domain name or a public IPv4 address using live server-side DNS and DNSBL queries.

## Prerequisites

- **Node.js 18+** (Node 20+ or 22+ recommended)
- **npm**

## Quickstart

1. **Install dependencies:**
   ```bash
   npm install
   ```

2. **Configure environment variables:**
   Create a `.env.local` file in the project root and add your Spamhaus Data Query Service (DQS) key:
   ```bash
   printf 'SPAMHAUS_DQS_KEY=your_key_here\n' > .env.local
   ```
   ```powershell
   "SPAMHAUS_DQS_KEY=your_key_here" | Set-Content .env.local
   ```
   ```env
   SPAMHAUS_DQS_KEY=your_key_here
   ```
   *(Next.js loads `.env`, `.env.local` and `.env.development.local` — any of them works. If `SPAMHAUS_DQS_KEY` is omitted or left as the placeholder, all other checks still run normally and Spamhaus DBL is reported as `Could Not Check`. All env files are git-ignored.)*

3. **Start the development server:**
   ```bash
   npm run dev
   ```

4. **Open the app:**
   Visit [http://localhost:3000](http://localhost:3000) in your browser.

## Environment variables

| Variable | Required | Purpose |
| :---- | :---- | :---- |
| `SPAMHAUS_DQS_KEY` | No | Spamhaus Data Query Service key. Without it Spamhaus DBL is skipped and reported as *Could Not Check*. |
| `DNS_SERVERS` | No | Comma-separated resolvers used for every lookup. Overrides the built-in fallback (`8.8.8.8`, then `1.1.1.1` — 1.1.1.1 answers `SERVFAIL` for `multi.surbl.org`, which turns a ~280 ms SURBL lookup into a ~4 s one). |
| `DNSBL_CACHE_TTL_SECONDS` | No | DNSBL answer cache TTL in seconds (default `300`, `0` disables caching). |

## Rate Limits & Refused DNSBL Queries

- **Spamhaus DQS:** Requires a valid `SPAMHAUS_DQS_KEY` to query `<domain>.<key>.dbl.dq.spamhaus.net`. If the key is invalid, missing, or rate-limited, Spamhaus returns an administrative code (`127.255.255.254` or `127.255.255.255`). Queries from public or cloud-hosted resolvers are commonly refused with `127.255.255.254`.
- **SURBL:** Queries `<domain>.multi.surbl.org`. No key is needed for the free tier (organisations under 1,000 users or 250,000 messages a day). A listing answers `127.0.0.<bitmask>`; `127.0.0.1` means **your resolver/client IP is blocked**, not that the domain is listed, and is reported as *Could Not Check*.
- **Sender Score:** Queries `<d.c.b.a>.score.senderscore.com` (reputation score `0–100` via `127.0.4.X`) and `<d.c.b.a>.bl.score.senderscore.com` (blocklist). Anonymous access is limited to 10,000 queries per rolling 30 days, and a blocked or over-limit query returns `127.255.255.255`. High-volume or shared public DNS resolvers may also receive `127.255.255.255`, or `NXDOMAIN` when an IP has insufficient sending volume.

In all refused or rate-limited cases (`127.255.255.254` / `127.255.255.255`, `127.0.0.1`, `ETIMEOUT`, `ESERVFAIL`, `EREFUSED`), this app **never** reports the target as `Clean`—it explicitly marks the check as **Could Not Check** and displays the exact reason.

### Keeping query volume low

The providers above are free but quota-limited, so DNSBL answers are cached in-process for 5 minutes (`DNSBL_CACHE_TTL_SECONDS`; set it to `0` to disable caching). Only definitive answers and NXDOMAIN ("not listed") responses are cached — timeouts and other transient failures are always retried. The cache is per process, so a multi-instance deployment needs a shared cache.

## Scripts

- `npm run dev` — Start local development server
- `npm run build` — Build for production
- `npm run start` — Start production server
- `npm run typecheck` — Run TypeScript compiler check
- `npm test` — Run unit tests with Vitest
