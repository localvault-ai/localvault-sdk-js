import { describe, expect, it } from "vitest";
import { NoMembershipError, NotAMemberError, OrgHeaderMissingError, resolveIdentity } from "./identity.js";
import type { ShellSession } from "./session.js";

const KC = "11111111-1111-4111-8111-111111111111";
const ORG = "22222222-2222-4222-8222-222222222222";
const OTHER = "33333333-3333-4333-8333-333333333333";
const session = (organizations: Record<string, { id: string; name?: string }>, roles: string[] = []) =>
  ({ session: { id: "s" }, user: { id: "u", keycloakId: KC, email: "a@example.test", name: "A", roles, organizations } }) as ShellSession;

describe("resolveIdentity", () => {
  it("throws NoMembershipError without memberships", () => {
    expect(() => resolveIdentity(session({}), ORG)).toThrow(NoMembershipError);
  });
  it("throws OrgHeaderMissingError when the header is undefined", () => {
    expect(() => resolveIdentity(session({ acme: { id: ORG } }), undefined)).toThrow(OrgHeaderMissingError);
  });
  it("throws NotAMemberError for an org outside memberships", () => {
    expect(() => resolveIdentity(session({ acme: { id: ORG } }), OTHER)).toThrow(NotAMemberError);
  });
  it("returns the identity for a valid org", () => {
    const id = resolveIdentity(session({ acme: { id: ORG, name: "Acme" }, beta: { id: OTHER } }, ["admin"]), ORG);
    expect(id).toEqual({
      userId: KC,
      orgId: ORG,
      memberships: [{ alias: "acme", id: ORG, name: "Acme" }, { alias: "beta", id: OTHER }],
      email: "a@example.test",
      name: "A",
      roles: ["admin"],
    });
  });
});
