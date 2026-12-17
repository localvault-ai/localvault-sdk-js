import { createHash } from "node:crypto";
import { z } from "zod";

/** Cookie unknown, shell unreachable or a response that does not validate: one signal on purpose (map to 401). */
export class AuthResolutionError extends Error {}

const OrgMembershipSchema = z.object({ id: z.string().uuid(), name: z.string().optional() }).passthrough();

const ShellUserSchema = z
  .object({
    id: z.string().min(1),
    keycloakId: z.string().uuid(),
    email: z.string().optional(),
    name: z.string().optional(),
    roles: z.array(z.string()).default([]),
    organizations: z.record(z.string(), OrgMembershipSchema).default({}),
  })
  .passthrough();

/** Shape of the shell's GET /api/auth/get-session; a bare null body means "no session". */
export const ShellSessionResponseSchema = z
  .object({ session: z.object({ id: z.string() }).passthrough(), user: ShellUserSchema })
  .nullable();

export type ShellSession = NonNullable<z.infer<typeof ShellSessionResponseSchema>>;

export interface ShellSessionResolverOptions {
  /** The shell's internal origin, e.g. http://shell:3001. */
  shellInternalUrl: string;
  timeoutMs: number;
  cacheTtlMs: number;
}

/**
 * Fail-closed: network failure, timeout, non-200 and an unparseable body all
 * throw AuthResolutionError. Returns null when the shell says "no session".
 * The cache is per resolver, keyed by a hash of the cookie header.
 */
export function createShellSessionResolver(opts: ShellSessionResolverOptions) {
  const cache = new Map<string, { value: ShellSession | null; expiresAt: number }>();

  async function fetchSession(cookieHeader: string): Promise<ShellSession | null> {
    let body: unknown;
    try {
      const res = await fetch(`${opts.shellInternalUrl}/api/auth/get-session`, {
        headers: { cookie: cookieHeader },
        signal: AbortSignal.timeout(opts.timeoutMs),
      });
      if (!res.ok) throw new AuthResolutionError(`shell session lookup responded ${res.status}`);
      body = await res.json();
    } catch (err) {
      if (err instanceof AuthResolutionError) throw err;
      throw new AuthResolutionError("shell session lookup failed", { cause: err });
    }
    const parsed = ShellSessionResponseSchema.safeParse(body);
    if (!parsed.success) throw new AuthResolutionError("shell session response did not match the expected shape");
    return parsed.data;
  }

  return async function resolveShellSession(cookieHeader: string): Promise<ShellSession | null> {
    const key = createHash("sha256").update(cookieHeader).digest("hex");
    const hit = cache.get(key);
    if (hit && hit.expiresAt > Date.now()) return hit.value;
    const value = await fetchSession(cookieHeader);
    cache.set(key, { value, expiresAt: Date.now() + opts.cacheTtlMs });
    return value;
  };
}
