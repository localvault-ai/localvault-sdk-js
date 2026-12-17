# Changelog

## 0.2.1

- Client: `deviceLogin` rejects a non-finite or non-positive `interval` or `expires_in` from the device endpoint with `DeviceLoginError("failed")`.

## 0.2.0 (2026-11-29)

- Server: `verifyAccessToken` verifies Keycloak user tokens (JWKS, RS256/ES256, issuer, audience, exactly one organization) and returns the same `Identity` as the shell session path, with `via` and `clientId`.
- Server: `resolveRequestIdentity` accepts the shell session cookie or a bearer token, never both. Error classes map to 401 (`UnauthenticatedError`, `TokenRejectedError`), 400 (`AmbiguousCredentialsError`, `OrgHeaderMissingError`), 403 (`NotAMemberError`), 503 (`AuthResolutionError`).
- Server: `mapOrganizations` and `mapRoles`, shared with the LocalVault shell.
- Client: `deviceLogin`, `getAccessToken` and `logout` for CLIs and agents (OAuth device grant, local token store with 0600/0700 permissions and refresh).
- Node `^20.19.0 || ^22.12.0 || >=23` (jose 6 is ESM; the CommonJS build relies on require(esm)).

## 0.1.0

- Minimal client with bearer authentication; shell session resolver and organization identity for external apps.
