import type { ShellSession } from "./session.js";

export const ORG_HEADER = "localvault-org-id";

export class NoMembershipError extends Error {}
export class OrgHeaderMissingError extends Error {}
export class NotAMemberError extends Error {}

export interface Membership {
  alias: string;
  id: string;
  name?: string;
}

/** Who the caller is for this request, and the one org it acts in. */
export interface Identity {
  userId: string;
  orgId: string;
  memberships: Membership[];
  email?: string;
  name?: string;
  roles: string[];
  /** How the caller authenticated; absent on identities built by resolveIdentity alone. */
  via?: "session" | "token";
  /** For tokens, the OAuth client that obtained it (`azp`), for audit. */
  clientId?: string;
}

/**
 * The org header is an assertion: it becomes an org id only when found in the
 * memberships the shell vouched for. A missing header is refused even with a
 * single membership.
 */
export function resolveIdentity(session: ShellSession, claimedOrgId: string | undefined): Identity {
  const memberships: Membership[] = Object.entries(session.user.organizations).map(([alias, org]) => ({
    alias,
    id: org.id,
    ...(org.name ? { name: org.name } : {}),
  }));
  if (memberships.length === 0) throw new NoMembershipError("caller belongs to no organization");
  if (!claimedOrgId) throw new OrgHeaderMissingError(`specify the ${ORG_HEADER} header`);
  if (!memberships.some((m) => m.id === claimedOrgId)) {
    throw new NotAMemberError("caller is not a member of the requested organization");
  }
  return {
    userId: session.user.keycloakId,
    orgId: claimedOrgId,
    memberships,
    email: session.user.email,
    name: session.user.name,
    roles: session.user.roles,
  };
}
