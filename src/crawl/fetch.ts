/** Why a fetch did not produce a parsed JSON value. */
export interface FetchProblem {
  /** HTTP status when the server answered with a non-2xx status. */
  readonly status?: number;
  /** Short description written by the fetcher, such as `timeout` or `body over 10 MiB`. */
  readonly message: string;
}

/** What an injected fetcher returns: parsed JSON (still untrusted) or a problem. */
export type FetchJsonResult = { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly error: FetchProblem };

/**
 * Fetches a URL and parses it as JSON. Crawlers take one of these instead of calling the
 * network, so they run offline in tests and can move onto forge-core's HTTP client later.
 * Implementations are expected to cap the body size and time out; they must not throw.
 */
export type FetchJson = (url: string) => Promise<FetchJsonResult>;

/** What an injected text fetcher returns: the body as text (still untrusted) or a problem. */
export type FetchTextResult = { readonly ok: true; readonly value: string } | { readonly ok: false; readonly error: FetchProblem };

/**
 * Fetches a URL and returns its body as text, for feeds that are not JSON (such as RSS).
 * The same contract as {@link FetchJson}: cap the body size, time out, never throw.
 */
export type FetchText = (url: string) => Promise<FetchTextResult>;

/** What an injected byte fetcher returns: the body (still untrusted) or a problem. */
export type FetchBytesResult = { readonly ok: true; readonly value: Uint8Array } | { readonly ok: false; readonly error: FetchProblem };

/**
 * Fetches a URL and returns its body as bytes, for package archives. The same contract as
 * {@link FetchJson}, and the body must be refused once it passes `maxBytes`. Callers check the
 * requested URL's host; an implementation that follows redirects must check each hop the same way
 * (or not follow them).
 */
export type FetchBytes = (url: string, maxBytes: number) => Promise<FetchBytesResult>;
