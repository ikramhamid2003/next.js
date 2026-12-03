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
 *
 * Exports:
 *   - resolve4Cached(): resolve an A record, serving repeated lookups from the
 *     cache and re-throwing the original error so callers keep their existing
 *     "not listed" and "lookup failed" handling;
 *   - getCacheTtlSeconds(): read the TTL from DNSBL_CACHE_TTL_SECONDS
 *     (default 300 seconds; 0 disables caching entirely);
 *   - clearDnsblCache(): empty the cache — used by the tests.
 */

import type { Resolver } from "node:dns/promises";

/** Default lifetime of a cache entry, in seconds (overridable via DNSBL_CACHE_TTL_SECONDS). */
const DEFAULT_TTL_SECONDS = 300;
/** Maximum number of cached hosts; the oldest entry is evicted when it is exceeded. */
const MAX_ENTRIES = 500;

/**
 * One cached DNS answer.
 */
interface CacheEntry {
  /** The addresses that were returned (empty for a cached NXDOMAIN). */
  addresses: string[];
  /** True when the cached result was "this host does not exist". */
  notFound: boolean;
  /** Unix timestamp (ms) at which this entry stops being served. */
  expiresAt: number;
}

/** The cache itself, keyed by the DNS host that was queried. */
const cache = new Map<string, CacheEntry>();

/**
 * Extracts the machine-readable error code from a Node.js system error.
 *
 * @param err The error thrown by a DNS lookup.
 * @returns The error code, or undefined when the error carries none.
 */
function getDnsErrorCode(err: unknown): string | undefined {
  if (err && typeof err === "object" && "code" in err) {
    /** The raw error code, when the error carries one. */
    const code = (err as { code?: unknown }).code;
    if (typeof code === "string") return code;
  }
  return undefined;
}

/**
 * Detects the "this host does not exist" family of DNS errors.
 *
 * @param err The error thrown by a DNS lookup.
 * @returns true when the error means the queried host does not exist.
 */
function isNotFoundError(err: unknown): boolean {
  /** The machine-readable code of the DNS failure. */
  const code = getDnsErrorCode(err);
  return code === "ENOTFOUND" || code === "ENODATA";
}

/**
 * Reads the cache lifetime from the environment.
 *
 * A value of 0 disables caching entirely; a missing, non-numeric or negative
 * value falls back to the 300-second default.
 *
 * @returns The cache TTL in seconds.
 */
export function getCacheTtlSeconds(): number {
  /** The raw env var value, trimmed, or undefined when it is not set. */
  const raw = process.env.DNSBL_CACHE_TTL_SECONDS?.trim();
  if (!raw) return DEFAULT_TTL_SECONDS;
  /** The env var parsed as a number. */
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < 0) return DEFAULT_TTL_SECONDS;
  return parsed;
}

/**
 * Empties the DNSBL cache.
 *
 * Used by the test suite to make sure each test starts from a clean cache.
 */
export function clearDnsblCache(): void {
  cache.clear();
}

/**
 * Stores a cache entry, evicting the oldest one when the cache is full.
 *
 * @param host  The DNS host that was queried.
 * @param entry The answer to remember.
 */
function store(host: string, entry: CacheEntry): void {
  if (cache.size >= MAX_ENTRIES) {
    /** The key of the entry that was inserted first. */
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(host, entry);
}

/**
 * Builds the ENOTFOUND error that a cached NXDOMAIN re-throws.
 *
 * @param host The host that does not exist.
 * @returns An error carrying the ENOTFOUND code.
 */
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
    /** The cached entry for this host, if there is one. */
    const hit = cache.get(host);
    if (hit && hit.expiresAt > Date.now()) {
      if (hit.notFound) throw notFoundError(host);
      return [...hit.addresses];
    }
  }

  try {
    /** The addresses the resolver returned for this host. */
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
