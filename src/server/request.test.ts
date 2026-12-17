import { describe, expect, it, vi } from "vitest";
import { NotAMemberError, OrgHeaderMissingError, type Identity } from "./identity.js";
import { AmbiguousCredentialsError, UnauthenticatedError, resolveRequestIdentity } from "./request.js";
import { type ShellSession } from "./session.js";
import { TokenRejectedError } from "./token.js";

const KC = "11111111-1111-4111-8111-111111111111";
const ORG = "22222222-2222-4222-8222-222222222222";
const OTHER = "33333333-3333-4333-8333-333333333333";
const session = { session: { id: "s" }, user: { id: "u", keycloakId: KC, roles: [], organizations: { acme: { id: ORG } } } } as ShellSession;
const tokenIdentity: Identity = { userId: KC, orgId: ORG, memberships: [{ alias: "acme", id: ORG }], roles: [], via: "token", clientId: "localvault-cli" };

const deps = () => ({
  resolveShellSession: vi.fn(async () => session as ShellSession | null),
  verifyToken: vi.fn(async (t: string) => {
    if (t !== "good") throw new TokenRejectedError("signature");
    return tokenIdentity;
  }),
});

describe("resolveRequestIdentity", () => {
  it("cookie only: the shell path, via=session, header required", async () => {
    const d = deps();
    const id = await resolveRequestIdentity({ cookie: "c=1", orgHeader: ORG }, d);
    expect(id.via).toBe("session");
    expect(id.orgId).toBe(ORG);
    expect(d.verifyToken).not.toHaveBeenCalled();
    await expect(resolveRequestIdentity({ cookie: "c=1" }, deps())).rejects.toBeInstanceOf(OrgHeaderMissingError);
  });
  it("cookie with no shell session is an UnauthenticatedError", async () => {
    const d = deps();
    d.resolveShellSession.mockResolvedValue(null);
    await expect(resolveRequestIdentity({ cookie: "c=1", orgHeader: ORG }, d)).rejects.toBeInstanceOf(UnauthenticatedError);
  });
  it("bearer only: verified token, header optional", async () => {
    const d = deps();
    expect(await resolveRequestIdentity({ authorization: "Bearer good" }, d)).toEqual(tokenIdentity);
    expect(d.resolveShellSession).not.toHaveBeenCalled();
    expect((await resolveRequestIdentity({ authorization: "bearer good", orgHeader: ORG }, d)).orgId).toBe(ORG);
  });
  it("bearer with a header that differs from the token org: NotAMemberError (403)", async () => {
    await expect(resolveRequestIdentity({ authorization: "Bearer good", orgHeader: OTHER }, deps())).rejects.toBeInstanceOf(NotAMemberError);
  });
  it("cookie and bearer together: AmbiguousCredentialsError (400), nothing is verified", async () => {
    const d = deps();
    await expect(resolveRequestIdentity({ cookie: "c=1", authorization: "Bearer good", orgHeader: ORG }, d)).rejects.toBeInstanceOf(AmbiguousCredentialsError);
    expect(d.verifyToken).not.toHaveBeenCalled();
    expect(d.resolveShellSession).not.toHaveBeenCalled();
  });
  it("a bad bearer is TokenRejectedError; a non-Bearer scheme is not a token", async () => {
    await expect(resolveRequestIdentity({ authorization: "Bearer bad" }, deps())).rejects.toBeInstanceOf(TokenRejectedError);
    const d = deps();
    await expect(resolveRequestIdentity({ authorization: "Basic abc" }, d)).rejects.toBeInstanceOf(TokenRejectedError);
    expect(d.verifyToken).not.toHaveBeenCalled();
  });
  it("no credentials at all: UnauthenticatedError", async () => {
    await expect(resolveRequestIdentity({}, deps())).rejects.toBeInstanceOf(UnauthenticatedError);
  });
});
