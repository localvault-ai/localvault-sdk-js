import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { randomBytes } from "node:crypto";

// Errors never carry token material: messages use fixed text plus an RFC 6749 error code.
export class DeviceLoginError extends Error {
  constructor(readonly code: "expired_token" | "access_denied" | "timeout" | "failed", detail?: string) {
    super(`device login ${code}${detail ? `: ${detail}` : ""}`);
    this.name = "DeviceLoginError";
  }
}

/** Transient refresh failure (network, 5xx, 429, other 4xx): the stored session is kept, retry later. */
export class TokenRefreshError extends Error {
  constructor(detail?: string) {
    super(`token refresh failed (retryable)${detail ? `: ${detail}` : ""}`);
    this.name = "TokenRefreshError";
  }
}

/** No usable stored session: run deviceLogin again. */
export class LoginRequiredError extends Error {
  constructor() {
    super("login required: run deviceLogin");
    this.name = "LoginRequiredError";
  }
}

export interface TokenKey {
  issuer: string;
  clientId: string;
  audience: string;
  org: string;
  /** Token store directory. Default ~/.config/localvault. */
  dir?: string;
  fetch?: typeof fetch;
}

export interface DeviceLoginOptions extends TokenKey {
  offline: boolean;
  /** Receives the text to show the user. Default: stderr. */
  onPrompt?: (text: string) => void;
  /** Injectable for tests; default setTimeout. */
  sleep?: (ms: number) => Promise<void>;
}

export interface GetAccessTokenOptions extends TokenKey {
  now?: () => number;
}

interface Entry {
  access_token: string;
  refresh_token?: string;
  expires_at: number;
}

const GRANT_DEVICE = "urn:ietf:params:oauth:grant-type:device_code";
const defaultSleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const code = (b: unknown) => {
  const e = (b as { error?: unknown } | null)?.error;
  return typeof e === "string" && /^[a-z_]{1,40}$/.test(e) ? e : undefined;
};

// ---- validation and store

const NAME = /^[A-Za-z0-9._-]+$/;
function norm(o: TokenKey): TokenKey {
  if (!NAME.test(o.org)) throw new TypeError("org must match /^[A-Za-z0-9._-]+$/");
  if (!NAME.test(o.audience)) throw new TypeError("audience must match /^[A-Za-z0-9._-]+$/");
  return { ...o, issuer: o.issuer.replace(/\/+$/, "") };
}
const storeDir = (o: { dir?: string }) => o.dir ?? join(homedir(), ".config", "localvault");
const keyOf = (o: TokenKey) => JSON.stringify([o.issuer, o.clientId, o.audience, o.org]);

function checkOwned(path: string, wide: number, what: string) {
  const st = lstatSync(path);
  if (st.isSymbolicLink()) throw new Error(`token store ${what} is a symlink: ${path}`);
  // POSIX only: Windows has no uid; there the store relies on the user profile ACLs.
  if (process.getuid && st.uid !== process.getuid()) throw new Error(`token store ${what} is not owned by the current user: ${path}`);
  if (st.mode & wide) throw new Error(`token store ${what} has too wide permissions: ${path}`);
}

function readStore(dir: string): Record<string, Entry> {
  const file = join(dir, "tokens.json");
  if (!existsSync(dir)) return {};
  checkOwned(dir, 0o077, "directory");
  if (!existsSync(file)) return {};
  checkOwned(file, 0o077, "file");
  try {
    return JSON.parse(readFileSync(file, "utf8"));
  } catch {
    throw new Error(`token store is not valid JSON: ${file}`);
  }
}

function writeStore(dir: string, data: Record<string, Entry>) {
  if (existsSync(dir)) checkOwned(dir, 0o077, "directory");
  else mkdirSync(dir, { recursive: true, mode: 0o700 });
  chmodSync(dir, 0o700);
  const tmp = join(dir, `.tokens.${randomBytes(6).toString("hex")}.tmp`);
  writeFileSync(tmp, JSON.stringify(data), { mode: 0o600 });
  renameSync(tmp, join(dir, "tokens.json"));
}

function save(o: TokenKey, e: Entry) {
  const dir = storeDir(o);
  writeStore(dir, { ...readStore(dir), [keyOf(o)]: e });
}

/**
 * Deletes the local entry only. Server-side revocation (offline session, Keycloak
 * DELETE users/{id}/consents/{client}) is the L12 concern, not done here.
 */
export async function logout(o: TokenKey): Promise<void> {
  o = norm(o);
  const dir = storeDir(o);
  const s = readStore(dir);
  delete s[keyOf(o)];
  writeStore(dir, s);
}

// ---- http

/** Every request gets a timeout: 30 s, or what is left of the deadline. */
function req(f: typeof fetch, url: string, init?: RequestInit, deadline?: number) {
  const left = deadline === undefined ? 30_000 : Math.max(1, deadline - Date.now());
  return f(url, { ...init, signal: AbortSignal.timeout(Math.min(30_000, left)) });
}
const post = (f: typeof fetch, url: string, body: Record<string, string>, deadline?: number) =>
  req(f, url, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded", Accept: "application/json" }, body: new URLSearchParams(body) }, deadline);
const jsonOf = (res: Response) => res.json().catch(() => null) as Promise<Record<string, any> | null>;

async function discover(o: TokenKey) {
  const f = o.fetch ?? globalThis.fetch;
  const res = await req(f, `${o.issuer}/.well-known/openid-configuration`);
  if (!res.ok) throw new Error(`discovery failed: HTTP ${res.status}`);
  const d = await jsonOf(res);
  if (!d?.token_endpoint) throw new Error("discovery: no token_endpoint");
  return { device: d.device_authorization_endpoint as string | undefined, token: d.token_endpoint as string, f };
}

function toEntry(b: { access_token?: string; refresh_token?: string; expires_in?: number }, now: number, prevRefresh?: string): Entry | null {
  if (!b.access_token) return null;
  return { access_token: b.access_token, refresh_token: b.refresh_token ?? prevRefresh, expires_at: now + (b.expires_in ?? 300) * 1000 };
}

// ---- flows

/** RFC 8628 device authorization grant. Stores the tokens and returns the access token. */
export async function deviceLogin(o: DeviceLoginOptions): Promise<{ accessToken: string }> {
  o = norm(o) as DeviceLoginOptions;
  const { device, token, f } = await discover(o);
  if (!device) throw new Error("discovery: no device_authorization_endpoint");
  const sleep = o.sleep ?? defaultSleep;
  const scope = ["openid", `organization:${o.org}`, o.audience, ...(o.offline ? ["offline_access"] : [])].join(" ");

  const dres = await post(f, device, { client_id: o.clientId, scope });
  if (!dres.ok) throw new DeviceLoginError("failed", `device endpoint HTTP ${dres.status}`);
  const d = await jsonOf(dres);
  if (!d?.device_code || !d.user_code || !d.verification_uri) throw new DeviceLoginError("failed", "invalid device response");

  const text = d.verification_uri_complete
    ? `Open ${d.verification_uri_complete} to sign in (code ${d.user_code}).\n`
    : `Open ${d.verification_uri} and enter the code ${d.user_code}.\n`;
  (o.onPrompt ?? ((t) => process.stderr.write(t)))(text);

  const expiresIn = d.expires_in ?? 600;
  const secs = d.interval ?? 5;
  if (![expiresIn, secs].every((v) => Number.isFinite(v) && v > 0 && v <= 86400)) throw new DeviceLoginError("failed", "invalid device response");
  const deadline = Date.now() + expiresIn * 1000;
  let interval = secs * 1000;
  for (;;) {
    await sleep(interval);
    if (Date.now() >= deadline) throw new DeviceLoginError("timeout");
    let res: Response;
    try {
      res = await post(f, token, { grant_type: GRANT_DEVICE, device_code: d.device_code, client_id: o.clientId }, deadline);
    } catch {
      interval *= 2; // RFC 8628 3.5: back off on connection trouble, until the deadline
      continue;
    }
    const body = await jsonOf(res);
    if (res.ok) {
      const e = body && toEntry(body, Date.now());
      if (!e) throw new DeviceLoginError("failed", "invalid token response");
      save(o, e);
      return { accessToken: e.access_token };
    }
    const err = code(body);
    if (err === "authorization_pending") continue;
    if (err === "slow_down") interval += 5000;
    else if (err === "expired_token" || err === "access_denied") throw new DeviceLoginError(err);
    else throw new DeviceLoginError("failed", err ?? `token endpoint HTTP ${res.status}`);
  }
}

const inflight = new Map<string, Promise<string>>();

/** A valid access token, refreshed when 60 s or less are left. Concurrent calls share one refresh. */
export async function getAccessToken(o: GetAccessTokenOptions): Promise<string> {
  o = norm(o) as GetAccessTokenOptions;
  const id = `${storeDir(o)}\0${keyOf(o)}`;
  let p = inflight.get(id);
  if (!p) {
    p = fetchToken(o).finally(() => inflight.delete(id));
    inflight.set(id, p);
  }
  return p;
}

async function fetchToken(o: GetAccessTokenOptions): Promise<string> {
  const now = o.now ?? Date.now;
  const dir = storeDir(o);
  let e = readStore(dir)[keyOf(o)];
  if (!e) throw new LoginRequiredError();
  if (e.expires_at - now() > 60_000) return e.access_token;

  const gone = async () => {
    await logout(o);
    throw new LoginRequiredError();
  };
  for (let attempt = 0; ; attempt++) {
    if (!e.refresh_token) return gone();
    const sent = e.refresh_token;
    let res: Response;
    try {
      const { token, f } = await discover(o);
      res = await post(f, token, { grant_type: "refresh_token", refresh_token: sent, client_id: o.clientId });
    } catch {
      throw new TokenRefreshError("network");
    }
    const body = await jsonOf(res);
    if (res.ok) {
      const next = body && toEntry(body, now(), sent);
      if (!next) throw new TokenRefreshError("invalid response");
      save(o, next);
      return next.access_token;
    }
    if (res.status !== 400 || code(body) !== "invalid_grant") throw new TokenRefreshError(`HTTP ${res.status}`);
    // invalid_grant: maybe another process rotated the token meanwhile. Re-read before giving up.
    const cur = readStore(dir)[keyOf(o)];
    if (!cur || cur.refresh_token === sent || attempt > 0) return gone();
    if (cur.expires_at - now() > 60_000) return cur.access_token;
    e = cur;
  }
}
