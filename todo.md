Build a complete, production-ready Next.js application (App Router, TypeScript, Tailwind CSS) from scratch with no database. The app checks email deliverability and reputation for either a domain or an IPv4 address.

### 1. Project Architecture & Files
Create a minimal, clean structure using Next.js App Router:
- `app/page.tsx`: The single UI page (client-side form + structured report display).
- `app/api/check/route.ts`: The single server-side API route handling validation and all DNS lookups.
- `lib/dns-checks.ts`: Server-side DNS resolution, blocklist queries, SPF/DMARC parsing, timeout wrappers, and verdict generation.
- `lib/validation.ts`: Input detection (domain vs. IPv4) and strict validation rules.
- `types/report.ts`: Shared TypeScript interfaces for the API request/response.
- `.env.example`: Template containing `SPAMHAUS_DQS_KEY=your_key_here`.
- `README.md`: Concise setup instructions to get the app running locally in under 5 minutes.

### 2. Input Validation Rules (`lib/validation.ts`)
- Trim whitespace and lowercase the input. Strip trailing dots or accidental `http://`/`https://` prefixes if helpful, or reject invalid formats cleanly.
- **Auto-detection:** Determine whether the input is an IPv4 address or a domain name.
- **Public IPv4 Only:**
  - Accept valid public IPv4 addresses only.
  - Explicitly reject IPv6 addresses with a clear error message (e.g., `"IPv6 addresses are not supported. Please enter a public IPv4 address or a domain."`).
  - Explicitly reject private, loopback, link-local, multicast, carrier-grade NAT, and reserved IPv4 ranges (`0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.0.2.0/24`, `192.168.0.0/16`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, `224.0.0.0/4`, `240.0.0.0/4`) with a clear error message explaining why.
- **Domain Validation:** Validate standard FQDN syntax (valid labels, valid TLD, no spaces/invalid characters).

### 3. Server-Side DNS Execution & Reliability (`lib/dns-checks.ts`)
- Use Node.js `dns/promises` (`Resolver` or `dns.promises`) strictly on the server—never in the browser.
- **Parallel Execution & Timeouts:** Run independent checks concurrently using `Promise.allSettled`. Wrap every DNS query in a strict per-query timeout (e.g., 4000ms) so one slow or unresponsive DNSBL provider never blocks or crashes the report.
- **Check Status Tri-State:** Every individual check must return one of three statuses:
  - `listed` (with details/return codes)
  - `clean`
  - `could_not_check` (with a human-readable `reason`)
- **Refused / Rate-Limited DNSBL Responses:**
  - Handle DNS error codes (`ENOTFOUND` / `NXDOMAIN` means not listed -> `clean`; `ETIMEOUT`, `ESERVFAIL`, `EREFUSED` -> `could_not_check` with reason).
  - **Crucial:** If a DNSBL returns an administrative/refused status code—specifically `127.255.255.254` or `127.255.255.255` (from Spamhaus or Sender Score)—classify it as `could_not_check` (e.g., `"Query refused by provider (rate limit or invalid/missing key)"`), **never** as `clean`.

### 4. Specific Checks to Implement

#### A. When Input is a Domain:
1. **MX Records:**
   - Query MX records sorted by priority.
   - For each MX hostname found, resolve its `A` (IPv4) records to verify whether it resolves to IPs.
   - Collect unique mail server IPs for the Sender Score check below.
2. **Blocklists (Domain & Mail Server IPs):**
   - **Spamhaus DBL:** Read `process.env.SPAMHAUS_DQS_KEY`. If missing, mark Spamhaus DBL as `could_not_check` (`"SPAMHAUS_DQS_KEY not configured"`). If present, query `<domain>.<SPAMHAUS_DQS_KEY>.dbl.dq.spamhaus.net` (A record). Any `127.0.1.x` response = `listed` (include meaning if standard code); `NXDOMAIN` = `clean`; `127.255.255.x` = `could_not_check`.
   - **SURBL:** Query `<domain>.multi.surbl.org` (A record). Any `127.0.0.x` response = `listed`; `NXDOMAIN` = `clean`; `127.255.255.x` = `could_not_check`.
   - **Mail Server IPs on Sender Score:** For each resolved MX IPv4 address (reverse octets to `d.c.b.a`):
     - **Sender Score Reputation:** Query `://senderscore.com` (A record). If `127.0.4.X`, the reputation score is `X` (0–100). If `127.255.255.255` or `NXDOMAIN`/error, mark as `could_not_check` with reason.
     - **Sender Score Blocklist:** Query `://senderscore.com` (A record). `127.0.0.2` (or `127.0.0.x`) = `listed`; `NXDOMAIN` = `clean`; `127.255.255.255` = `could_not_check`.
3. **SPF Record:**
   - Query `TXT` records for the domain and filter for records starting with `v=spf1` (case-insensitive).
   - Report: whether a record was found, whether it is valid (e.g., fail validation if multiple `v=spf1` records exist or syntax is malformed), and extract the `"all"` qualifier (`-all` HardFail, `~all` SoftFail, `?all` Neutral, `+all` Pass, or `missing`).
4. **DMARC Record:**
   - Query `TXT` records for `_dmarc.<domain>` and filter for `v=DMARC1`.
   - Report: whether a record was found, the raw record, and the extracted `p=` policy (`reject`, `quarantine`, `none`, or `missing`).

#### B. When Input is a Public IPv4 Address (`a.b.c.d` -> reversed `d.c.b.a`):
1. **Sender Score:**
   - **Reputation Score (0–100):** Query `://senderscore.com` (A record -> `127.0.4.<score>`).
   - **Blocklist Result:** Query `://senderscore.com` (A record -> `127.0.0.x` = `listed`, `NXDOMAIN` = `clean`, `127.255.255.255` = `could_not_check`).
2. **Reverse DNS (FCrDNS):**
   - Perform `dns.reverse(ip)` to get PTR hostname(s).
   - If a PTR hostname exists, perform `dns.resolve4(ptrHostname)` to verify Forward-Confirmed Reverse DNS (whether the PTR hostname resolves back to the exact same input IPv4 address).

### 5. Plain-English Verdict Generator
Generate a single, prominent plain-English verdict sentence at the top of the report summarizing what is wrong and what to fix first, prioritized by severity:
1. Any active blocklist listing (Spamhaus DBL, SURBL, or Sender Score blocklist) -> Tell them which blocklist flagged it and to request delisting / stop spam source first.
2. Missing/invalid MX records (for domains) or missing/mismatched Reverse DNS (for IPv4) -> Tell them to configure valid MX or matching PTR/A records first.
3. Missing or invalid SPF, or permissive `+all` / `?all` -> Tell them to publish a valid SPF record ending in `~all` or `-all`.
4. Missing DMARC or `p=none` -> Tell them to add a DMARC record or upgrade `p=none` to `p=quarantine`/`p=reject`.
5. Low Sender Score (< 70) -> Flag poor sending reputation.
6. If everything passes cleanly -> State clearly that no critical issues were found (mentioning any checks that could not be completed, if applicable).

### 6. UI/UX (`app/page.tsx`)
- Clean, modern, responsive interface with a single input field (with quick-fill example chips for testing a domain and an IPv4) and a submit button with a loading spinner.
- Display clear validation errors returned by the API.
- At the top of the results, display a highlighted banner with the **plain-English verdict line** and a badge showing detected type (`Domain` vs `IPv4`).
- Render each check in a clean card/section with distinct color-coded status badges:
  - **Clean** (Green)
  - **Listed / Issue** (Red)
  - **Could Not Check** (Amber/Gray, displaying the exact reason)
- Show raw DNS records (SPF, DMARC, MX targets + IPs, PTR hostname) in readable monospace blocks.

### 7. README.md
Write a clear, concise `README.md` with:
- Prerequisites (Node.js 18+)
- 4-step quickstart (`npm install`, copy `.env.example` to `.env.local` and add optional `SPAMHAUS_DQS_KEY`, `npm run dev`, open `http://localhost:3000`)
- Brief note on how Spamhaus DQS and Sender Score handle rate limits/refused queries.

Generate all files completely without placeholders or `TODO` comments.
