import { NotAMemberError, resolveIdentity, type Identity } from "./identity.js";
import type { ShellSession } from "./session.js";
import { TokenRejectedError } from "./token.js";

/** No shell session for the cookie, or no credentials at all (map to 401). */
export class UnauthenticatedError extends Error {}

/** Cookie and bearer on the same request: refused rather than guessing which wins (map to 400). */
export class AmbiguousCredentialsError extends Error {}

export interface RequestCredentials {
  cookie?: string;
  /** The raw Authorization header. */
  authorization?: string;
  /** The `localvault-org-id` header. */
  orgHeader?: string;
}

export interface RequestIdentityDeps {
  /** Typically createShellSessionResolver(...). */
  resolveShellSession: (cookie: string) => Promise<ShellSession | null>;
  /** Typically (t) => verifyAccessToken(t, { issuer, audience, jwksUrl }). */
  verifyToken: (token: string) => Promise<Identity>;
}

/**
 * Cookie only: the shell path. Bearer only: a verified Keycloak token, whose single
 * org wins and which an org header may only repeat. Both: refused.
 */
export async function resolveRequestIdentity(req: RequestCredentials, deps: RequestIdentityDeps): Promise<Identity> {
  if (req.cookie && req.authorization) throw new AmbiguousCredentialsError("send either a cookie or a bearer token, not both");
  if (req.authorization) {
    const m = /^Bearer\s+(\S+)$/i.exec(req.authorization.trim());
    if (!m) throw new TokenRejectedError("malformed");
    const identity = await deps.verifyToken(m[1]!);
    if (req.orgHeader && req.orgHeader !== identity.orgId) {
      throw new NotAMemberError("caller is not a member of the requested organization");
    }
    return identity;
  }
  if (req.cookie) {
    const session = await deps.resolveShellSession(req.cookie);
    if (!session) throw new UnauthenticatedError("no shell session");
    return { ...resolveIdentity(session, req.orgHeader), via: "session" };
  }
  throw new UnauthenticatedError("no credentials");
}
