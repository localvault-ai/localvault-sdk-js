import { describe, expect, it } from 'vitest';
import { droppedOrganizationCount, mapOrganizations } from './organizations.js';

const uuid1 = 'e891d6d2-2b3a-4b7e-9a1a-1a2b3c4d5e6f';
const uuid2 = '11b0f2a1-7c4d-4e2a-8b9c-9f8e7d6c5b4a';
const uuid3 = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
const T1 = '3f2504e0-4f89-41d3-9a0c-0305e82c3301';
const T2 = '7c9e6679-7425-40de-944b-e07fc1f90ae7';
/** The Keycloak attribute shape: multivalued, so an array. */
const tn = (t: string) => ({ tenant_id: [t] });

describe('mapOrganizations', () => {
  it('maps organizations of two tenants, keyed by alias, with each one\'s tenantId', () => {
    const claim = { initech: { id: uuid1, ...tn(T1) }, globex: { id: uuid2, ...tn(T2) } };
    expect(mapOrganizations(claim)).toEqual({
      initech: { id: uuid1, tenantId: T1 },
      globex: { id: uuid2, tenantId: T2 },
    });
  });

  it('maps exactly one organization', () => {
    expect(mapOrganizations({ globex: { id: uuid2, ...tn(T1) } })).toEqual({ globex: { id: uuid2, tenantId: T1 } });
  });

  it('yields an empty map, not an error, when the claim is absent', () => {
    expect(mapOrganizations(undefined)).toEqual({});
    expect(mapOrganizations(null)).toEqual({});
  });

  it('yields an empty map for a claim that is present but empty', () => {
    expect(mapOrganizations({})).toEqual({});
  });

  it('drops entries whose id is missing, not a string, or not a well-formed UUID, without throwing', () => {
    const claim = {
      good: { id: uuid1, ...tn(T1) },
      noId: { ...tn(T1) },
      numericId: { id: 12345, ...tn(T1) },
      notAUuid: { id: 'initech', ...tn(T1) },
      nullValue: null,
    };
    expect(mapOrganizations(claim)).toEqual({ good: { id: uuid1, tenantId: T1 } });
  });

  it('is case-insensitive on the org UUID but does not otherwise normalise it', () => {
    const upper = uuid3.toUpperCase();
    expect(mapOrganizations({ org: { id: upper, ...tn(T1) } })).toEqual({ org: { id: upper, tenantId: T1 } });
  });

  it('a second sign-in with a changed membership set overwrites, not merges', () => {
    const first = mapOrganizations({ initech: { id: uuid1, ...tn(T1) }, globex: { id: uuid2, ...tn(T2) } });
    const second = mapOrganizations({ initech: { id: uuid1, ...tn(T1) } }); // removed from globex
    expect(Object.keys(first)).toEqual(['initech', 'globex']);
    expect(second).toEqual({ initech: { id: uuid1, tenantId: T1 } });
  });

  describe('tenant_id (S4)', () => {
    it('drops an org WITHOUT tenant_id, keeps the others, and does not throw', () => {
      const claim = { tenanted: { id: uuid1, ...tn(T1) }, legacy: { id: uuid2 } };
      const mapped = mapOrganizations(claim);
      expect(mapped).toEqual({ tenanted: { id: uuid1, tenantId: T1 } });
      expect(droppedOrganizationCount(claim, mapped)).toBe(1);
    });

    it('rejects a malformed tenant_id: not a UUID, empty, numeric, several values, wrong type', () => {
      const claim = {
        notUuid: { id: uuid1, tenant_id: ['acme'] },
        empty: { id: uuid2, tenant_id: [] },
        numeric: { id: uuid3, tenant_id: [42] },
        two: { id: 'c1a2b3c4-1111-4222-8333-444455556666', tenant_id: [T1, T2] },
        notArray: { id: 'd1a2b3c4-1111-4222-8333-444455556666', tenant_id: { x: 1 } },
        sqlish: { id: 'e1a2b3c4-1111-4222-8333-444455556666', tenant_id: [`${T1}'; drop table x;--`] },
      };
      expect(mapOrganizations(claim)).toEqual({});
    });

    it('accepts the bare string form too (a mapper without multivalued) and lower-cases the UUID', () => {
      expect(mapOrganizations({ a: { id: uuid1, tenant_id: T1.toUpperCase() } })).toEqual({ a: { id: uuid1, tenantId: T1 } });
    });

    it('a user whose every org lacks a tenant ends with no memberships (sign-in is not an error)', () => {
      expect(mapOrganizations({ a: { id: uuid1 }, b: { id: uuid2 } })).toEqual({});
    });
  });
});


describe('the organization name', () => {
  /**
   * Keycloak's own `name` field never reaches a token: the claim is keyed by
   * alias and carries the id, and no mapper flag adds the name (measured on
   * KC 26.6). A `displayName` ATTRIBUTE does travel, and it is the only way a
   * service can show "Initech SA" where it would otherwise show
   * "initech".
   */
  it('comes from the displayName attribute, unwrapped from Keycloak\u2019s array', () => {
    const claim = { initech: { id: '0f8c2b1e-6a4d-4c3b-9e2f-7d5a1b3c4e6f', ...tn(T1), displayName: ['Initech SA'] } };
    expect(mapOrganizations(claim)).toEqual({ initech: { id: '0f8c2b1e-6a4d-4c3b-9e2f-7d5a1b3c4e6f', name: 'Initech SA', tenantId: T1 } });
  });

  it('is simply absent for an organization created before the attribute existed', () => {
    const claim = { globex: { id: '3a9e7c2d-1b4f-4e8a-b6d0-c5f2e9a1d7b3', ...tn(T1) } };
    expect(mapOrganizations(claim)).toEqual({ globex: { id: '3a9e7c2d-1b4f-4e8a-b6d0-c5f2e9a1d7b3', tenantId: T1 } });
  });

  it('ignores a blank attribute rather than showing an empty name', () => {
    const claim = { acme: { id: '3a9e7c2d-1b4f-4e8a-b6d0-c5f2e9a1d7b3', ...tn(T1), displayName: ['  '] } };
    expect(mapOrganizations(claim).acme).toEqual({ id: '3a9e7c2d-1b4f-4e8a-b6d0-c5f2e9a1d7b3', tenantId: T1 });
  });
});

describe('prototype keys', () => {
  it('a __proto__ alias cannot hide an org from the count or pollute the result', () => {
    const claim = JSON.parse(`{"__proto__":{"id":"${uuid1}","tenant_id":["${T1}"]},"acme":{"id":"${uuid2}","tenant_id":["${T1}"]}}`);
    const mapped = mapOrganizations(claim);
    expect(Object.keys(mapped)).toHaveLength(2);
    expect(Object.getPrototypeOf(mapped)).toBeNull();
  });
});
