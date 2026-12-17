import { test, expect, vi, beforeEach, afterEach } from "vitest";
import { mkdtempSync, symlinkSync, mkdirSync, statSync, chmodSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deviceLogin, getAccessToken, logout, DeviceLoginError, LoginRequiredError, TokenRefreshError } from "./login.js";

const issuer = "https://auth.example/realms/lv";
const base = { issuer, clientId: "localvault-cli", audience: "app-server", org: "acme" };
const AT = "AT-secret-1", RT = "RT-secret-1", AT2 = "AT-secret-2", RT2 = "RT-secret-2";
let dir: string;

const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { "content-type": "application/json" } });
const device = { device_code: "DC-secret", user_code: "ABCD-EFGH", verification_uri: "https://auth.example/device", verification_uri_complete: "https://auth.example/device?user_code=ABCD-EFGH", expires_in: 600, interval: 5 };

function mock(tokenReplies: Response[]) {
  const calls: { url: string; body: URLSearchParams }[] = [];
  const f = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
    const u = String(url);
    if (u === `${issuer}/.well-known/openid-configuration`)
      return json({ device_authorization_endpoint: `${issuer}/device`, token_endpoint: `${issuer}/token` });
    calls.push({ url: u, body: new URLSearchParams(String(init?.body)) });
    if (u === `${issuer}/device`) return json(device);
    return tokenReplies.shift()!;
  });
  return { f: f as unknown as typeof fetch, calls };
}
const ok = (at = AT, rt = RT, exp = 300) => json({ access_token: at, refresh_token: rt, expires_in: exp });

beforeEach(() => {
  dir = join(mkdtempSync(join(tmpdir(), "lv-")), "localvault");
});
afterEach(() => vi.useRealTimers());

test("discovery, device request, exact scope, prompt, store 0600/0700", async () => {
  const { f, calls } = mock([ok()]);
  const prompts: string[] = [];
  const r = await deviceLogin({ ...base, offline: true, onPrompt: (p) => prompts.push(p), fetch: f, dir, sleep: async () => {} });
  expect(calls[0]!.body.get("scope")).toBe("openid organization:acme app-server offline_access");
  expect(calls[0]!.body.get("client_id")).toBe("localvault-cli");
  expect(prompts.join("")).toContain(device.verification_uri_complete);
  expect(r.accessToken).toBe(AT);
  expect(calls[1]!.body.get("device_code")).toBe("DC-secret");
  expect(calls[1]!.body.get("grant_type")).toBe("urn:ietf:params:oauth:grant-type:device_code");
  expect(statSync(dir).mode & 0o777).toBe(0o700);
  expect(statSync(join(dir, "tokens.json")).mode & 0o777).toBe(0o600);
  expect(readdirSync(dir)).toEqual(["tokens.json"]); // atomic: no temp left behind
  expect(Object.keys(JSON.parse(readFileSync(join(dir, "tokens.json"), "utf8")))).toEqual([JSON.stringify([issuer, "localvault-cli", "app-server", "acme"])]);
});

test("scope without offline", async () => {
  const { f, calls } = mock([ok()]);
  await deviceLogin({ ...base, offline: false, onPrompt: () => {}, fetch: f, dir, sleep: async () => {} });
  expect(calls[0]!.body.get("scope")).toBe("openid organization:acme app-server");
});

test("prompt falls back to uri + user code", async () => {
  const { f } = mock([ok()]);
  const orig = { ...device };
  delete (device as Partial<typeof device>).verification_uri_complete;
  const prompts: string[] = [];
  await deviceLogin({ ...base, offline: false, onPrompt: (p) => prompts.push(p), fetch: f, dir, sleep: async () => {} });
  Object.assign(device, orig);
  expect(prompts.join("")).toContain("https://auth.example/device");
  expect(prompts.join("")).toContain("ABCD-EFGH");
});

test("polling: pending, slow_down (+5s), success, with fake timers", async () => {
  vi.useFakeTimers();
  const { f, calls } = mock([json({ error: "authorization_pending" }, 400), json({ error: "slow_down" }, 400), ok()]);
  const p = deviceLogin({ ...base, offline: false, onPrompt: () => {}, fetch: f, dir });
  await vi.advanceTimersByTimeAsync(0);
  expect(calls.length).toBe(1); // device request only, first poll waits one interval
  await vi.advanceTimersByTimeAsync(4999);
  expect(calls.length).toBe(1);
  await vi.advanceTimersByTimeAsync(1); // t=5s: poll 1 pending
  expect(calls.length).toBe(2);
  await vi.advanceTimersByTimeAsync(5000); // t=10s: poll 2 slow_down
  expect(calls.length).toBe(3);
  await vi.advanceTimersByTimeAsync(9999); // interval now 10s
  expect(calls.length).toBe(3);
  await vi.advanceTimersByTimeAsync(1);
  expect((await p).accessToken).toBe(AT);
});

test("expired_token and access_denied are typed", async () => {
  for (const code of ["expired_token", "access_denied"] as const) {
    const { f } = mock([json({ error: code }, 400)]);
    const e = await deviceLogin({ ...base, offline: false, onPrompt: () => {}, fetch: f, dir, sleep: async () => {} }).catch((x) => x);
    expect(e).toBeInstanceOf(DeviceLoginError);
    expect(e.code).toBe(code);
  }
});

test.each([["interval", 0], ["interval", -1], ["interval", 86401], ["expires_in", 0], ["expires_in", -1], ["expires_in", 86401]])("%s=%s is rejected as failed before polling", async (field, val) => {
  const dev = device as unknown as Record<string, number>;
  const saved = dev[field];
  dev[field] = val;
  const { f, calls } = mock([ok()]);
  const e = await deviceLogin({ ...base, offline: false, onPrompt: () => {}, fetch: f, dir, sleep: async () => {} }).catch((x) => x);
  dev[field] = saved;
  expect(e).toBeInstanceOf(DeviceLoginError);
  expect(e.code).toBe("failed");
  expect(calls.length).toBe(1); // device request only
});

test("expires_in is a hard deadline", async () => {
  vi.useFakeTimers();
  const { f } = mock(Array.from({ length: 200 }, () => json({ error: "authorization_pending" }, 400)));
  const p = deviceLogin({ ...base, offline: false, onPrompt: () => {}, fetch: f, dir }).catch((x) => x);
  await vi.advanceTimersByTimeAsync(700_000);
  const e = await p;
  expect(e).toBeInstanceOf(DeviceLoginError);
  expect(e.code).toBe("timeout");
});

test("getAccessToken: valid token returned without refresh; refresh when < 60s", async () => {
  const { f } = mock([ok()]);
  await deviceLogin({ ...base, offline: true, onPrompt: () => {}, fetch: f, dir, sleep: async () => {} });
  const m = mock([]);
  expect(await getAccessToken({ ...base, fetch: m.f, dir })).toBe(AT);
  expect(m.calls.length).toBe(0);
  const m2 = mock([ok(AT2, RT2, 300)]);
  const later = () => Date.now() + 250_000; // 50 s left
  expect(await getAccessToken({ ...base, fetch: m2.f, dir, now: later })).toBe(AT2);
  expect(m2.calls[0]!.body.get("grant_type")).toBe("refresh_token");
  expect(m2.calls[0]!.body.get("refresh_token")).toBe(RT);
  const m3 = mock([]);
  expect(await getAccessToken({ ...base, fetch: m3.f, dir })).toBe(AT2); // persisted
});

test("failed refresh throws LoginRequiredError and removes the entry; no token in message", async () => {
  const { f } = mock([ok()]);
  await deviceLogin({ ...base, offline: true, onPrompt: () => {}, fetch: f, dir, sleep: async () => {} });
  const m = mock([json({ error: "invalid_grant", error_description: `bad ${RT}` }, 400)]);
  const e = await getAccessToken({ ...base, fetch: m.f, dir, now: () => Date.now() + 290_000 }).catch((x) => x);
  expect(e).toBeInstanceOf(LoginRequiredError);
  for (const s of [AT, RT, "DC-secret"]) expect(e.message).not.toContain(s);
  expect(JSON.parse(readFileSync(join(dir, "tokens.json"), "utf8"))).toEqual({});
  await expect(getAccessToken({ ...base, fetch: m.f, dir })).rejects.toBeInstanceOf(LoginRequiredError);
});

test("no entry means LoginRequiredError; logout deletes", async () => {
  await expect(getAccessToken({ ...base, fetch: mock([]).f, dir })).rejects.toBeInstanceOf(LoginRequiredError);
  const { f } = mock([ok()]);
  await deviceLogin({ ...base, offline: false, onPrompt: () => {}, fetch: f, dir, sleep: async () => {} });
  await logout({ ...base, dir });
  await expect(getAccessToken({ ...base, fetch: mock([]).f, dir })).rejects.toBeInstanceOf(LoginRequiredError);
});

test("refuses file with 0644 and dir with 0755, error has no token", async () => {
  const { f } = mock([ok()]);
  await deviceLogin({ ...base, offline: false, onPrompt: () => {}, fetch: f, dir, sleep: async () => {} });
  const file = join(dir, "tokens.json");
  chmodSync(file, 0o644);
  let e = await getAccessToken({ ...base, fetch: mock([]).f, dir }).catch((x) => x);
  expect(e.message).toMatch(/permissions/);
  expect(e.message).not.toContain(AT);
  chmodSync(file, 0o600);
  chmodSync(dir, 0o755);
  e = await getAccessToken({ ...base, fetch: mock([]).f, dir }).catch((x) => x);
  expect(e.message).toMatch(/permissions/);
  chmodSync(dir, 0o700);
  writeFileSync(file, "not json", { mode: 0o600 });
  e = await getAccessToken({ ...base, fetch: mock([]).f, dir }).catch((x) => x);
  expect(e).toBeInstanceOf(Error);
});

test("token endpoint failure messages do not contain tokens", async () => {
  const { f } = mock([json({ error: "server_error", error_description: `leak ${AT}` }, 500)]);
  const e = await deviceLogin({ ...base, offline: false, onPrompt: () => {}, fetch: f, dir, sleep: async () => {} }).catch((x) => x);
  expect(e.message).not.toContain(AT);
  expect(e.message).not.toContain("DC-secret");
});

// ---- review fixes

const login = (f: typeof fetch, extra: Partial<Parameters<typeof deviceLogin>[0]> = {}) =>
  deviceLogin({ ...base, offline: true, onPrompt: () => {}, fetch: f, dir, sleep: async () => {}, ...extra });
const storeOf = () => JSON.parse(readFileSync(join(dir, "tokens.json"), "utf8"));
const soon = () => Date.now() + 290_000;

test("refresh 502 / 429 / network error keep the store and throw TokenRefreshError", async () => {
  await login(mock([ok()]).f);
  const before = readFileSync(join(dir, "tokens.json"), "utf8");
  for (const r of [json({}, 502), json({ error: "invalid_request" }, 400), json({ error: "invalid_grant" }, 401)]) {
    await expect(getAccessToken({ ...base, fetch: mock([r]).f, dir, now: soon })).rejects.toBeInstanceOf(TokenRefreshError);
  }
  const boom = (async (u: string) => { if (u.endsWith("/token")) throw new Error("ECONNRESET"); return mock([]).f(u); }) as unknown as typeof fetch;
  await expect(getAccessToken({ ...base, fetch: boom, dir, now: soon })).rejects.toBeInstanceOf(TokenRefreshError);
  expect(readFileSync(join(dir, "tokens.json"), "utf8")).toBe(before);
});

test("invalid_grant (400) removes the entry", async () => {
  await login(mock([ok()]).f);
  await expect(getAccessToken({ ...base, fetch: mock([json({ error: "invalid_grant" }, 400)]).f, dir, now: soon })).rejects.toBeInstanceOf(LoginRequiredError);
  expect(storeOf()).toEqual({});
});

test("concurrent getAccessToken share one refresh; store ends with the rotated RT", async () => {
  await login(mock([ok()]).f);
  const m = mock([ok(AT2, RT2)]); // a second refresh would find no reply and crash
  const [a, b] = await Promise.all([getAccessToken({ ...base, fetch: m.f, dir, now: soon }), getAccessToken({ ...base, fetch: m.f, dir, now: soon })]);
  expect([a, b]).toEqual([AT2, AT2]);
  expect(m.calls.length).toBe(1);
  expect(Object.values(storeOf())[0]).toMatchObject({ refresh_token: RT2 });
});

test("invalid_grant after another process rotated the token retries with the new one", async () => {
  await login(mock([ok()]).f);
  const key = Object.keys(storeOf())[0]!;
  const m = mock([json({ error: "invalid_grant" }, 400), ok("AT-3", "RT-3")]);
  const f = (async (u: string, init?: RequestInit) => {
    if (u.endsWith("/token") && m.calls.filter((c) => c.url.endsWith("/token")).length === 0) {
      // the other process rotated RT to RT-other, already expired access token
      writeFileSync(join(dir, "tokens.json"), JSON.stringify({ [key]: { access_token: "x", refresh_token: "RT-other", expires_at: 0 } }), { mode: 0o600 });
    }
    return m.f(u, init);
  }) as unknown as typeof fetch;
  expect(await getAccessToken({ ...base, fetch: f, dir, now: soon })).toBe("AT-3");
  expect(m.calls[1]!.body.get("refresh_token")).toBe("RT-other");
  expect(Object.values(storeOf())[0]).toMatchObject({ refresh_token: "RT-3" });
});

test("input validation: scope injection, wildcard org, bad audience", async () => {
  const f = mock([ok()]).f;
  for (const bad of [{ org: "acme evil" }, { org: "*" }, { org: "a|b" }, { audience: "x y" }, { audience: "" }]) {
    await expect(login(f, bad)).rejects.toBeInstanceOf(TypeError);
    await expect(getAccessToken({ ...base, ...bad, fetch: f, dir })).rejects.toBeInstanceOf(TypeError);
    await expect(logout({ ...base, ...bad, dir })).rejects.toBeInstanceOf(TypeError);
  }
});

test("store key: no collision between audience/org (a|b,c vs a,b|c), clientId and trailing slash", async () => {
  await login(mock([ok("AT-ab", RT)]).f, { audience: "a.b", org: "c" });
  await login(mock([ok("AT-other-client", RT)]).f, { audience: "a.b", org: "c", clientId: "other" });
  expect(Object.keys(storeOf()).length).toBe(2);
  expect(await getAccessToken({ ...base, audience: "a.b", org: "c", issuer: issuer + "//", fetch: mock([]).f, dir })).toBe("AT-ab");
});

test("rotated refresh token is saved and sent on the next refresh; client_id on refresh", async () => {
  await login(mock([ok()]).f);
  const m1 = mock([ok(AT2, RT2, 100)]);
  await getAccessToken({ ...base, fetch: m1.f, dir, now: soon });
  expect(m1.calls[0]!.body.get("client_id")).toBe("localvault-cli");
  const m2 = mock([ok("AT-3", "RT-3")]);
  await getAccessToken({ ...base, fetch: m2.f, dir, now: () => Date.now() + 360_000 });
  expect(m2.calls[0]!.body.get("refresh_token")).toBe(RT2);
});

test("poll sends client_id; slow_down persists for later polls", async () => {
  vi.useFakeTimers();
  const { f, calls } = mock([json({ error: "slow_down" }, 400), json({ error: "authorization_pending" }, 400), ok()]);
  const p = deviceLogin({ ...base, offline: false, onPrompt: () => {}, fetch: f, dir });
  await vi.advanceTimersByTimeAsync(5000); // poll 1: slow_down, interval 10 s
  expect(calls[1]!.body.get("client_id")).toBe("localvault-cli");
  await vi.advanceTimersByTimeAsync(10_000); // poll 2: pending
  expect(calls.length).toBe(3);
  await vi.advanceTimersByTimeAsync(9999); // still 10 s, not back to 5
  expect(calls.length).toBe(3);
  await vi.advanceTimersByTimeAsync(1);
  expect((await p).accessToken).toBe(AT);
});

test("refresh threshold: 61 s left no refresh, 59 s left refresh", async () => {
  await login(mock([ok()]).f);
  const m = mock([ok(AT2, RT2)]);
  expect(await getAccessToken({ ...base, fetch: m.f, dir, now: () => Date.now() + 239_000 })).toBe(AT);
  expect(m.calls.length).toBe(0);
  expect(await getAccessToken({ ...base, fetch: m.f, dir, now: () => Date.now() + 241_000 })).toBe(AT2);
  expect(m.calls.length).toBe(1);
});

test("server error code outside the whitelist becomes failed and is not echoed", async () => {
  const raw = "Evil Code <" + AT + ">";
  const { f } = mock([json({ error: raw }, 400)]);
  const e = await login(f).catch((x) => x);
  expect(e).toBeInstanceOf(DeviceLoginError);
  expect(e.code).toBe("failed");
  expect(e.message).not.toContain("Evil");
  expect(e.message).not.toContain(AT);
});

test("symlinked store directory is refused", async () => {
  const real = join(dir, "..", "real");
  mkdirSync(real, { mode: 0o700 });
  symlinkSync(real, dir);
  await expect(login(mock([ok()]).f)).rejects.toThrow(/symlink/);
});

test("missing expires_in defaults to 600 s deadline", async () => {
  vi.useFakeTimers();
  const saved = device.expires_in;
  delete (device as Partial<typeof device>).expires_in;
  const { f } = mock(Array.from({ length: 200 }, () => json({ error: "authorization_pending" }, 400)));
  const p = deviceLogin({ ...base, offline: false, onPrompt: () => {}, fetch: f, dir }).catch((x) => x);
  await vi.advanceTimersByTimeAsync(700_000);
  device.expires_in = saved;
  expect((await p).code).toBe("timeout");
});

test("poll network error doubles the interval and continues", async () => {
  vi.useFakeTimers();
  let n = 0;
  const m = mock([ok()]);
  const f = (async (u: string, init?: RequestInit) => {
    if (u.endsWith("/token") && n++ === 0) throw new Error("ECONNRESET");
    return m.f(u, init);
  }) as unknown as typeof fetch;
  const p = deviceLogin({ ...base, offline: false, onPrompt: () => {}, fetch: f, dir });
  await vi.advanceTimersByTimeAsync(5000); // poll 1 throws, interval 10 s
  await vi.advanceTimersByTimeAsync(9999);
  expect(n).toBe(1);
  await vi.advanceTimersByTimeAsync(1);
  expect((await p).accessToken).toBe(AT);
});

test("non-JSON device and token responses become DeviceLoginError failed without body", async () => {
  const f1 = (async (u: string) => (u.includes("well-known") ? json({ device_authorization_endpoint: `${issuer}/device`, token_endpoint: `${issuer}/token` }) : new Response(`<html>${AT}`, { status: 200 }))) as unknown as typeof fetch;
  const e = await login(f1).catch((x) => x);
  expect(e).toBeInstanceOf(DeviceLoginError);
  expect(e.code).toBe("failed");
  expect(e.message).not.toContain(AT);
  const m = mock([new Response(`<html>${AT}`, { status: 502 })]);
  const e2 = await login(m.f).catch((x) => x);
  expect(e2).toBeInstanceOf(DeviceLoginError);
  expect(e2.message).not.toContain(AT);
});

test("store owned by another user is refused", async () => {
  const dir = mkdtempSync(join(tmpdir(), "lv-uid-"));
  chmodSync(dir, 0o700);
  writeFileSync(join(dir, "tokens.json"), "{}", { mode: 0o600 });
  const spy = vi.spyOn(process, "getuid").mockReturnValue(process.getuid!() + 1);
  try {
    await expect(getAccessToken({ issuer: "https://kc.example/realms/x", clientId: "localvault-cli", audience: "app-server", org: "acme", dir })).rejects.toThrow(/not owned by the current user/);
  } finally {
    spy.mockRestore();
  }
});
