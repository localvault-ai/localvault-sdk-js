import { SignJWT, createLocalJWKSet, exportJWK, generateKeyPair, type JWTVerifyGetKey } from "jose";
import { beforeAll, describe, expect, it } from "vitest";
import { TokenRejectedError, verifyAccessToken } from "./token.js";

const ISS = "https://auth.example.test/realms/localvault";
const AUD = "app";
const USER = "11111111-1111-4111-8111-111111111111";
const ORG = "22222222-2222-4222-8222-222222222222";
const ORG2 = "33333333-3333-4333-8333-333333333333";
const T1 = "3f2504e0-4f89-41d3-9a0c-0305e82c3301";

type Key = Awaited<ReturnType<typeof generateKeyPair>>["privateKey"];

let signer: Key;
let foreign: Key;
let keys: ReturnType<typeof createLocalJWKSet>;

beforeAll(async () => {
  const a = await generateKeyPair("RS256");
  const b = await generateKeyPair("RS256");
  signer = a.privateKey;
  foreign = b.privateKey;
  keys = createLocalJWKSet({ keys: [{ ...(await exportJWK(a.publicKey)), kid: "k1", alg: "RS256", use: "sig" }] });
});

const orgClaim = { acme: { id: ORG, tenant_id: [T1], displayName: ["Acme"] } };

async function mint(over: Record<string, unknown> = {}, o: { key?: Key; alg?: string; exp?: string } = {}) {
  const claims: Record<string, unknown> = {
    typ: "Bearer",
    azp: "localvault-cli",
    email: "a@example.test",
    name: "A",
    realm_access: { roles: ["lv-admin"] },
    organization: orgClaim,
    ...over,
  };
  return new SignJWT(claims)
    .setProtectedHeader({ alg: o.alg ?? "RS256", kid: "k1" })
    .setIssuer((claims.iss as string | undefined) ?? ISS)
    .setAudience((claims.aud as string | undefined) ?? AUD)
    .setSubject(USER)
    .setIssuedAt()
    .setExpirationTime(o.exp ?? "5m")
    .sign(o.key ?? signer);
}

const opts = { issuer: ISS, audience: AUD, keys: ((h, t) => keys(h, t)) as JWTVerifyGetKey };

async function rejected(token: string) {
  const err = await verifyAccessToken(token, opts).then(
    () => undefined,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(TokenRejectedError);
  return err as TokenRejectedError;
}

describe("verifyAccessToken", () => {
  it("returns the Identity for a valid token, with via=token and azp as clientId", async () => {
    expect(await verifyAccessToken(await mint(), opts)).toEqual({
      userId: USER,
      orgId: ORG,
      memberships: [{ alias: "acme", id: ORG, name: "Acme" }],
      email: "a@example.test",
      name: "A",
      roles: ["lv-admin"],
      via: "token",
      clientId: "localvault-cli",
    });
  });

  it("rejects an expired token", async () => {
    await rejected(await mint({}, { exp: "-1m" }));
  });
  it("accepts a just-expired token within clockToleranceSec", async () => {
    await expect(verifyAccessToken(await mint({}, { exp: "-5s" }), { ...opts, clockToleranceSec: 30 })).resolves.toBeDefined();
  });
  it("rejects a token signed by a foreign key", async () => {
    await rejected(await mint({}, { key: foreign }));
  });
  it("rejects a wrong iss", async () => {
    await rejected(await mint({ iss: "https://evil.example.test/realms/x" }));
  });
  it("rejects a wrong aud", async () => {
    await rejected(await mint({ aud: "other-app" }));
  });
  it("rejects zero orgs", async () => {
    await rejected(await mint({ organization: {} }));
    await rejected(await mint({ organization: undefined }));
  });
  it("rejects two orgs", async () => {
    await rejected(await mint({ organization: { ...orgClaim, beta: { id: ORG2, tenant_id: [T1] } } }));
  });
  it("rejects an org without a valid tenant_id (it is dropped, leaving zero)", async () => {
    await rejected(await mint({ organization: { acme: { id: ORG } } }));
  });
  it("ignores an untenanted org next to a valid one", async () => {
    const id = await verifyAccessToken(await mint({ organization: { ...orgClaim, beta: { id: ORG2 } } }), opts);
    expect(id.orgId).toBe(ORG);
  });
  it("rejects alg none", async () => {
    const b64 = (o: object) => Buffer.from(JSON.stringify(o)).toString("base64url");
    const now = Math.floor(Date.now() / 1000);
    const body = { iss: ISS, aud: AUD, sub: USER, exp: now + 300, typ: "Bearer", organization: orgClaim };
    await rejected(`${b64({ alg: "none", typ: "JWT" })}.${b64(body)}.`);
  });
  it("rejects HS256 and other algorithms outside RS256/ES256", async () => {
    const t = await new SignJWT({ typ: "Bearer", organization: orgClaim })
      .setProtectedHeader({ alg: "HS256", kid: "k1" })
      .setIssuer(ISS).setAudience(AUD).setExpirationTime("5m")
      .sign(new TextEncoder().encode("0123456789abcdef0123456789abcdef"));
    await rejected(t);
  });
  it("rejects an asymmetric alg outside the allow-list (RS512) even with a key that has no alg", async () => {
    const pair = await generateKeyPair("RS512", { extractable: true });
    const open = createLocalJWKSet({ keys: [{ ...(await exportJWK(pair.publicKey)), kid: "k1" }] });
    const t = await new SignJWT({ typ: "Bearer", organization: orgClaim })
      .setProtectedHeader({ alg: "RS512", kid: "k1" })
      .setIssuer(ISS).setAudience(AUD).setSubject(USER).setExpirationTime("5m")
      .sign(pair.privateKey);
    const err = await verifyAccessToken(t, { issuer: ISS, audience: AUD, keys: open }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(TokenRejectedError);
    expect((err as TokenRejectedError).reason).toBe("signature");
  });
  it("rejects a token without exp", async () => {
    const t = await new SignJWT({ typ: "Bearer", organization: orgClaim })
      .setProtectedHeader({ alg: "RS256", kid: "k1" })
      .setIssuer(ISS).setAudience(AUD).setSubject(USER).sign(signer);
    await rejected(t);
  });
  it("rejects a token without sub", async () => {
    const t = await new SignJWT({ typ: "Bearer", organization: orgClaim })
      .setProtectedHeader({ alg: "RS256", kid: "k1" })
      .setIssuer(ISS).setAudience(AUD).setExpirationTime("5m").sign(signer);
    await rejected(t);
  });
  it("gives nbf in the future its own reason", async () => {
    const t = await new SignJWT({ typ: "Bearer", organization: orgClaim })
      .setProtectedHeader({ alg: "RS256", kid: "k1" })
      .setIssuer(ISS).setAudience(AUD).setSubject(USER).setNotBefore("10m").setExpirationTime("20m").sign(signer);
    expect((await rejected(t)).reason).toBe("not_yet_valid");
  });
  it("rejects typ other than Bearer (refresh, ID)", async () => {
    await rejected(await mint({ typ: "Refresh" }));
    await rejected(await mint({ typ: "ID" }));
    await rejected(await mint({ typ: undefined }));
  });
  it("rejects garbage", async () => {
    await rejected("not-a-jwt");
  });
  it("does not leak the reason in the message, keeps a reason code", async () => {
    const a = await rejected(await mint({ aud: "other-app" }));
    const b = await rejected(await mint({}, { exp: "-1m" }));
    expect(a.message).toBe(b.message);
    expect(a.message).not.toMatch(/aud|exp|signature|claim/i);
    expect(a.reason).not.toBe(b.reason);
    expect(a.cause).toBeDefined();
  });
});
