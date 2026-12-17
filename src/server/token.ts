import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from "jose";
import type { Identity } from "./identity.js";
import { mapOrganizations, mapRoles } from "./organizations.js";

export type TokenRejectedReason =
  | "malformed"
  | "signature"
  | "expired"
  | "not_yet_valid"
  | "issuer"
  | "audience"
  | "type"
  | "organization";

/**
 * Every token failure is this one class (map to 401). The message is generic on
 * purpose: a 401 never says why. The detail lives in `reason` and `cause`, for logs only.
 */
export class TokenRejectedError extends Error {
  constructor(
    readonly reason: TokenRejectedReason,
    cause?: unknown,
  ) {
    super("access token rejected", { cause });
    this.name = "TokenRejectedError";
  }
}

export interface VerifyAccessTokenOptions {
  /** Expected `iss`, e.g. https://auth.example/realms/localvault. */
  issuer: string;
  /** Expected `aud`: the app verifying the token. */
  audience: string;
  /** The realm's JWKS URL. Fetched and cached per URL. */
  jwksUrl?: string;
  /** Injectable key resolver (tests, or a pre-built jose key set). Wins over jwksUrl. */
  keys?: JWTVerifyGetKey;
  /** Default 5. */
  clockToleranceSec?: number;
}

// One remote key set per URL so its cache survives across requests.
const remoteSets = new Map<string, JWTVerifyGetKey>();

function keysFor(o: VerifyAccessTokenOptions): JWTVerifyGetKey {
  if (o.keys) return o.keys;
  if (!o.jwksUrl) throw new Error("verifyAccessToken needs keys or jwksUrl");
  let set = remoteSets.get(o.jwksUrl);
  if (!set) {
    set = createRemoteJWKSet(new URL(o.jwksUrl));
    remoteSets.set(o.jwksUrl, set);
  }
  return set;
}

function reasonOf(err: unknown): TokenRejectedReason {
  const code = (err as { code?: string } | null)?.code;
  const claim = (err as { claim?: string } | null)?.claim;
  if (code === "ERR_JWT_EXPIRED") return "expired";
  if (code === "ERR_JWT_CLAIM_VALIDATION_FAILED") return claim === "iss" ? "issuer" : claim === "aud" ? "audience" : claim === "exp" ? "expired" : claim === "nbf" ? "not_yet_valid" : "malformed";
  if (code === "ERR_JWS_SIGNATURE_VERIFICATION_FAILED" || code === "ERR_JWKS_NO_MATCHING_KEY" || code === "ERR_JOSE_ALG_NOT_ALLOWED") return "signature";
  return "malformed";
}

/**
 * Verifies a Keycloak access token (RS256/ES256 only) and builds the same
 * Identity as the cookie path. The token must carry exactly one usable org:
 * the one it acts in.
 */
export async function verifyAccessToken(token: string, opts: VerifyAccessTokenOptions): Promise<Identity> {
  const keys = keysFor(opts);
  let payload;
  try {
    ({ payload } = await jwtVerify(token, keys, {
      issuer: opts.issuer,
      audience: opts.audience,
      algorithms: ["RS256", "ES256"],
      clockTolerance: opts.clockToleranceSec ?? 5,
      requiredClaims: ["exp", "sub"],
    }));
  } catch (err) {
    throw new TokenRejectedError(reasonOf(err), err);
  }
  // Keycloak sets the payload `typ`: Bearer for access tokens, ID / Refresh / Offline otherwise.
  if (payload["typ"] !== "Bearer") throw new TokenRejectedError("type");
  const orgs = Object.entries(mapOrganizations(payload["organization"]));
  if (orgs.length !== 1) throw new TokenRejectedError("organization");
  const [alias, org] = orgs[0]!;
  const str = (v: unknown) => (typeof v === "string" ? v : undefined);
  if (typeof payload.sub !== "string" || payload.sub === "") throw new TokenRejectedError("malformed");
  return {
    userId: payload.sub,
    orgId: org.id,
    memberships: [{ alias, id: org.id, ...(org.name ? { name: org.name } : {}) }],
    email: str(payload["email"]),
    name: str(payload["name"]),
    roles: mapRoles(payload["realm_access"]),
    via: "token",
    ...(str(payload["azp"]) ? { clientId: str(payload["azp"]) } : {}),
  };
}
