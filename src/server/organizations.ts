/**
 * Keycloak `organization` claim and realm roles, mapped identically to the
 * shell (apps/shell/server/src/keycloak-profile.ts on LocalVault main), so a
 * cookie session and a bearer token yield the same memberships.
 *
 * Claim shape: `{ alias: { id: uuid, tenant_id: [uuid], displayName?: [string] } }`.
 * An entry without a well-formed UUID id or without exactly one valid UUID
 * `tenant_id` is dropped, never passed through and never an error: an org that
 * cannot be fenced must not reach a service.
 */
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export interface OrgMembership {
  id: string;
  /** The organization's own name, when Keycloak carries one. */
  name?: string;
  /** The tenant this organization belongs to (Keycloak org attribute `tenant_id`). */
  tenantId: string;
}

export function mapOrganizations(claim: unknown): Record<string, OrgMembership> {
  if (!claim || typeof claim !== "object") return {};
  // Null prototype: a `__proto__` alias must be an ordinary key, never the prototype setter.
  const out: Record<string, OrgMembership> = Object.create(null);
  for (const [alias, value] of Object.entries(claim as Record<string, unknown>)) {
    const id = (value as { id?: unknown } | null)?.id;
    const tenantId = tenantIdOf(value);
    if (typeof id === "string" && UUID_RE.test(id) && tenantId) {
      const name = displayNameOf(value);
      out[alias] = name ? { id, name, tenantId } : { id, tenantId };
    }
  }
  return out;
}

/** How many claim entries mapOrganizations dropped (for a count-only log line, never names). */
export function droppedOrganizationCount(claim: unknown, mapped: Record<string, unknown>): number {
  const n = claim && typeof claim === "object" ? Object.keys(claim).length : 0;
  return n - Object.keys(mapped).length;
}

/** `tenant_id` is a multivalued Keycloak attribute: valid only as a single UUID. */
function tenantIdOf(value: unknown): string | undefined {
  const raw = (value as { tenant_id?: unknown } | null)?.tenant_id;
  const only = Array.isArray(raw) ? (raw.length === 1 ? raw[0] : undefined) : raw;
  return typeof only === "string" && UUID_RE.test(only) ? only.toLowerCase() : undefined;
}

/** Keycloak attributes are multivalued; the name is the first non-empty one. */
function displayNameOf(value: unknown): string | undefined {
  const raw = (value as { displayName?: unknown } | null)?.displayName;
  const first = Array.isArray(raw) ? raw[0] : raw;
  return typeof first === "string" && first.trim() !== "" ? first.trim() : undefined;
}

export function mapRoles(realmAccess: unknown): string[] {
  const roles = (realmAccess as { roles?: unknown } | null)?.roles;
  return Array.isArray(roles) ? roles.filter((r): r is string => typeof r === "string") : [];
}
