import fs from 'fs';
import { createPrivateKey } from 'crypto';
import { SignJWT, importPKCS8 } from 'jose';
import { config } from '../config';

export const sleep = (ms: number) => new Promise<void>(r => setTimeout(r, ms));

/** Provides a Bearer token. */
export interface TokenProvider {
  getToken(): Promise<string | null>;
}

export class StaticTokenProvider implements TokenProvider {
  constructor(private token: string | null) {}
  async getToken() { return this.token; }
}

function readPem(path: string, inline?: string): string {
  if (inline) return inline;
  if (!path) throw new Error('No private key configured (set OKTA_SERVICE_PRIVATE_KEY or OKTA_SERVICE_PRIVATE_KEY_PATH)');
  return fs.readFileSync(path, 'utf8');
}

/** OAuth 2.0 client_credentials with private_key_jwt. Used by the scheduler (no user session). */
export class ServiceTokenProvider implements TokenProvider {
  private token: string | null = null;
  private expiresAt = 0;

  async getToken(): Promise<string | null> {
    const s = config.service;
    if (s.mode === 'none') return null;
    if (this.token && Date.now() < this.expiresAt - 60_000) return this.token;

    const tokenUrl = `${config.okta.orgUrl}/oauth2/v1/token`;
    const pem = readPem(s.privateKeyPath, s.privateKeyInline);
    const pkcs8 = createPrivateKey(pem).export({ format: 'pem', type: 'pkcs8' }).toString();
    const key = await importPKCS8(pkcs8, 'RS256');
    const assertion = await new SignJWT({})
      .setProtectedHeader({ alg: 'RS256', kid: s.privateKeyId || undefined })
      .setIssuer(s.clientId)
      .setSubject(s.clientId)
      .setAudience(tokenUrl)
      .setJti(`${Date.now()}-${Math.random().toString(36).slice(2)}`)
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(key);

    const body = new URLSearchParams({
      grant_type: 'client_credentials',
      scope: s.scopes.join(' '),
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: assertion,
    });
    const res = await fetch(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body,
    });
    if (!res.ok) {
      throw new Error(`Service token request failed: HTTP ${res.status} ${(await res.text()).slice(0, 300)}`);
    }
    const j: any = await res.json();
    this.token = j.access_token;
    this.expiresAt = Date.now() + (j.expires_in || 3600) * 1000;
    return this.token;
  }
}

export interface HttpResult<T> { data: T; link: string | null }

const REQUEST_TIMEOUT_MS = 60_000;

/** Errors worth retrying: connection reset, DNS, timeout, truncated body. HTTP error statuses are handled separately. */
const isNetworkError = (e: any) => e instanceof TypeError || e instanceof SyntaxError || e?.name === 'TimeoutError' || e?.name === 'AbortError';

/** Milliseconds to wait so that the collector leaves the rest of the rate limit to other integrations. */
export function throttleWaitMs(headers: { get(name: string): string | null }, percent: number, now = Date.now()): number {
  const num = (h: string) => parseInt(headers.get(h) || '', 10);
  const limit = num('x-rate-limit-limit'), remaining = num('x-rate-limit-remaining'), reset = num('x-rate-limit-reset');
  if (percent >= 100 || !(limit > 0) || !Number.isFinite(remaining) || !Number.isFinite(reset)) return 0;
  if (remaining > limit * (1 - percent / 100)) return 0;
  return Math.min(Math.max(0, reset * 1000 - now + 500), 60_000); // reset is an epoch in SECONDS
}

export class OktaHttp {
  constructor(private tokens: TokenProvider, private baseUrl = config.okta.orgUrl) {}

  absolute(pathOrUrl: string): string {
    return /^https?:\/\//.test(pathOrUrl) ? pathOrUrl : `${this.baseUrl}${pathOrUrl}`;
  }

  async get<T = any>(pathOrUrl: string, maxRetries = 5): Promise<HttpResult<T>> {
    const url = this.absolute(pathOrUrl);
    let attempt = 0;
    for (;;) {
      let res: Response, body: any;
      try {
        const token = await this.tokens.getToken();
        const headers: Record<string, string> = { Accept: 'application/json' };
        if (token) headers.Authorization = `Bearer ${token}`;
        res = await fetch(url, { headers, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
        body = res.ok ? await res.json() : res.status === 429 ? null : await res.text();
      } catch (e: any) {
        if (!isNetworkError(e) || ++attempt > maxRetries) throw e;
        await sleep(1000 * attempt);
        continue;
      }

      if (res.status === 429) {
        if (++attempt > maxRetries) throw new Error('Max retries exceeded for Okta rate limiting');
        // x-rate-limit-reset is an epoch timestamp in SECONDS
        const reset = parseInt(res.headers.get('x-rate-limit-reset') || '', 10);
        const waitMs = Number.isFinite(reset) ? Math.max(1000, reset * 1000 - Date.now() + 500) : 5000 * attempt;
        await sleep(Math.min(waitMs, 60_000));
        continue;
      }
      if (res.status >= 500 && ++attempt <= maxRetries) {
        await sleep(1000 * attempt);
        continue;
      }
      if (!res.ok) {
        const e: any = new Error(`Okta API ${res.status} for ${url.replace(this.baseUrl, '')}: ${String(body).slice(0, 200)}`);
        e.status = res.status;
        throw e;
      }
      const wait = throttleWaitMs(res.headers, config.collector.rateLimitPercent);
      if (wait) await sleep(wait);
      return { data: body as T, link: res.headers.get('link') };
    }
  }

  static nextLink(link: string | null): string | null {
    if (!link) return null;
    for (const part of link.split(',')) {
      if (part.includes('rel="next"')) {
        const m = part.match(/<([^>]+)>/);
        if (m) return m[1];
      }
    }
    return null;
  }

  /** Iterate all pages of a list endpoint. */
  async *pages<T = any>(pathOrUrl: string, delayMs = config.collector.requestDelayMs): AsyncGenerator<T[]> {
    let url: string | null = pathOrUrl;
    while (url) {
      const { data, link } = await this.get<T[]>(url);
      yield data;
      url = OktaHttp.nextLink(link);
      if (url && delayMs) await sleep(delayMs);
    }
  }
}
