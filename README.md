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
   Copy `.env.example` to `.env.local` and optionally add your Spamhaus Data Query Service (DQS) key:
   ```bash
   cp .env.example .env.local
   ```
   ```env
   SPAMHAUS_DQS_KEY=your_key_here
   ```
   *(If `SPAMHAUS_DQS_KEY` is omitted or left as the placeholder, all other checks still run normally and Spamhaus DBL is reported as `Could Not Check`.)*

3. **Start the development server:**
   ```bash
   npm run dev
   ```

4. **Open the app:**
   Visit [http://localhost:3000](http://localhost:3000) in your browser.

## Rate Limits & Refused DNSBL Queries

- **Spamhaus DQS:** Requires a valid `SPAMHAUS_DQS_KEY` to query `<domain>.<key>.dbl.dq.spamhaus.net`. If the key is invalid, missing, or rate-limited, Spamhaus returns an administrative code (`127.255.255.254` or `127.255.255.255`).
- **Sender Score:** Queries `<d.c.b.a>.score.senderscore.com` (reputation score `0–100` via `127.0.4.X`) and `<d.c.b.a>.bl.score.senderscore.com` (blocklist). High-volume or shared public DNS resolvers may receive `127.255.255.255` when rate-limited, or `NXDOMAIN` when an IP has insufficient sending volume.

In all refused or rate-limited cases (`127.255.255.254` / `127.255.255.255`, `ETIMEOUT`, `ESERVFAIL`, `EREFUSED`), this app **never** reports the target as `Clean`—it explicitly marks the check as **Could Not Check** and displays the exact reason.

## Scripts

- `npm run dev` — Start local development server
- `npm run build` — Build for production
- `npm run start` — Start production server
- `npm run typecheck` — Run TypeScript compiler check
- `npm test` — Run unit tests with Vitest
