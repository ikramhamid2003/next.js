import type { Resolver } from "node:dns/promises";

/**
 * In-process TTL cache for DNSBL lookups.
 *
 * poc.md requires the POC to stay low volume: Sender Score allows only 10,000
 * anonymous DNS queries per rolling 30 days, and Spamhaus DQS is quota-limited
 * per key. Caching the raw A-record answers keeps repeated lookups (the same
 * domain or IP checked over and over) off the providers' free quotas without
 * changing how an answer is classified.
 *
 * Only definitive answers and NXDOMAIN ("not listed") responses are cached.
 * Transient failures (timeout, SERVFAIL, refused) are never cached so a
 * recovered resolver is retried on the next request.
 */

const DEFAULT_TTL_SECONDS = 300;
const MAX_ENTRIES = 500;

interface CacheEntry {
  addresses: string[];
  notFound: boolean;
  expiresAt: number;
}

const cache = new Map<string, CacheEntry>();

function getDnsErrorCode(err: unknown): string | undefined {
  if (err && typeof err === "object" && "code" in err) {
    const code = (err as { code?: unknown }).code;
    if (typeof code === "string") return code;
  }
  return undefined;
}

function isNotFoundError(err: unknown): boolean {
  const code = getDnsErrorCode(err);
  return code === "ENOTFOUND" || code === "ENODATA";
}

export function getCacheTtlSeconds(): number {
  const raw = process.env.DNSBL_CACHE_TTL_SECONDS?.trim();
  if (!raw) return DEFAULT_TTL_SECONDS;
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < 0) return DEFAULT_TTL_SECONDS;
  return parsed;
}

export function clearDnsblCache(): void {
  cache.clear();
}

function store(host: string, entry: CacheEntry): void {
  if (cache.size >= MAX_ENTRIES) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(host, entry);
}

function notFoundError(host: string): Error {
  return Object.assign(new Error(`getaddrinfo ENOTFOUND ${host}`), {
    code: "ENOTFOUND",
  });
}

/**
 * Resolves the A record for `host`, serving repeated lookups from the cache.
 * Re-throws the original error (for example ENOTFOUND) so callers keep their
 * existing "not listed" and "lookup failed" handling.
 */
export async function resolve4Cached(
  host: string,
  resolver: Resolver,
  ttlSeconds: number = getCacheTtlSeconds()
): Promise<string[]> {
  if (ttlSeconds > 0) {
    const hit = cache.get(host);
    if (hit && hit.expiresAt > Date.now()) {
      if (hit.notFound) throw notFoundError(host);
      return [...hit.addresses];
    }
  }

  try {
    const addresses = await resolver.resolve4(host);
    if (ttlSeconds > 0) {
      store(host, {
        addresses,
        notFound: false,
        expiresAt: Date.now() + ttlSeconds * 1000,
      });
    }
    return addresses;
  } catch (err) {
    if (isNotFoundError(err) && ttlSeconds > 0) {
      store(host, {
        addresses: [],
        notFound: true,
        expiresAt: Date.now() + ttlSeconds * 1000,
      });
    }
    throw err;
  }
}
