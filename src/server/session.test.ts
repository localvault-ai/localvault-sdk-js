import { afterEach, describe, expect, it } from "vitest";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { AuthResolutionError, createShellSessionResolver } from "./session.js";

const KC = "11111111-1111-4111-8111-111111111111";
const ORG = "22222222-2222-4222-8222-222222222222";
const valid = {
  session: { id: "s1" },
  user: { id: "u1", keycloakId: KC, email: "a@example.test", name: "A", roles: ["admin"], organizations: { acme: { id: ORG, name: "Acme" } } },
};

let srv: Server;
let hits = 0;
async function stub(handler: (url: string, cookie: string | undefined) => { status?: number; body?: string; delayMs?: number }) {
  hits = 0;
  srv = createServer((req, res) => {
    hits++;
    const r = handler(req.url ?? "", req.headers.cookie);
    setTimeout(() => res.writeHead(r.status ?? 200).end(r.body), r.delayMs ?? 0);
  });
  await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", ok));
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`;
}
afterEach(() => new Promise<void>((ok) => srv.close(() => ok())));

const mk = (url: string) => createShellSessionResolver({ shellInternalUrl: url, timeoutMs: 50, cacheTtlMs: 10_000 });

describe("createShellSessionResolver", () => {
  it("returns the session on 200 and forwards the cookie to get-session", async () => {
    let seen: [string, string | undefined] = ["", undefined];
    const url = await stub((u, c) => ((seen = [u, c]), { body: JSON.stringify(valid) }));
    const s = await mk(url)("a=b");
    expect(s?.user.keycloakId).toBe(KC);
    expect(seen).toEqual(["/api/auth/get-session", "a=b"]);
  });
  it("returns null when the shell says no session", async () => {
    const url = await stub(() => ({ body: "null" }));
    expect(await mk(url)("a=b")).toBeNull();
  });
  it("rejects with AuthResolutionError on 500", async () => {
    const url = await stub(() => ({ status: 500 }));
    await expect(mk(url)("a=b")).rejects.toBeInstanceOf(AuthResolutionError);
  });
  it("rejects on timeout", async () => {
    const url = await stub(() => ({ body: "null", delayMs: 300 }));
    await expect(mk(url)("a=b")).rejects.toBeInstanceOf(AuthResolutionError);
  });
  it("rejects on non-JSON", async () => {
    const url = await stub(() => ({ body: "<html>" }));
    await expect(mk(url)("a=b")).rejects.toBeInstanceOf(AuthResolutionError);
  });
  it("rejects when user.keycloakId is missing", async () => {
    const { keycloakId: _k, ...user } = valid.user;
    const url = await stub(() => ({ body: JSON.stringify({ ...valid, user }) }));
    await expect(mk(url)("a=b")).rejects.toBeInstanceOf(AuthResolutionError);
  });
  it("caches within cacheTtlMs, per cookie", async () => {
    const url = await stub(() => ({ body: JSON.stringify(valid) }));
    const r = mk(url);
    await r("a=b");
    await r("a=b");
    expect(hits).toBe(1);
    await r("a=c");
    expect(hits).toBe(2);
  });
});
