# @localvault/sdk

JavaScript client for [LocalVault](https://localvault.ai), the on-premise AI platform by Sacco AI.

```js
import { Client } from "@localvault/sdk";

const lv = new Client("https://vault.example.ch", { token: "..." });
console.log(await lv.get("/health"));
```

## Server: resolving who is calling

`@localvault/sdk/server` turns a request into an `Identity` with `resolveRequestIdentity({ cookie, authorization, orgHeader }, { resolveShellSession, verifyToken })`.
Cookie only uses the shell session, bearer only verifies a Keycloak access token with `verifyAccessToken` (RS256/ES256, one org per token). Both together are refused.

Pass only the shell's session cookie as `cookie`, not the whole `Cookie` header with unrelated cookies: the session resolver forwards the string it is given to the shell as is, and uses its hash as the cache key (it does not pick the cookie by name).

Map errors to HTTP like this:

| Status | Errors |
| --- | --- |
| 401 | `UnauthenticatedError` (no credentials, no shell session), `TokenRejectedError` (never say why; `reason` is for logs) |
| 400 | `AmbiguousCredentialsError` (cookie and bearer together), `OrgHeaderMissingError` (cookie path without `localvault-org-id`) |
| 403 | `NotAMemberError` (org header not among the caller's orgs, or different from the token org) |
| 503 | `AuthResolutionError` (shell lookup failed) |

## CLI login

For command-line tools: log in once with the OAuth device flow (RFC 8628), then ask for a token whenever you need one.

```js
import { deviceLogin, getAccessToken, logout } from "@localvault/sdk";

const who = { issuer: "https://auth.example/realms/localvault", clientId: "localvault-cli", audience: "app-server", org: "acme" };
await deviceLogin({ ...who, offline: true });   // prints the URL and code on stderr, polls until approved
const token = await getAccessToken(who);        // refreshes when 60 s or less are left
await logout(who);                              // deletes the local entry only
```

- `audience` and `org` must match `/^[A-Za-z0-9._-]+$/` (else `TypeError`). `offline: true` adds `offline_access`. Pass `onPrompt` to show the URL yourself.
- Tokens live in `~/.config/localvault/tokens.json` (file 0600, directory 0700, owned by you, not a symlink). The SDK refuses to read a wider or foreign store. One entry per issuer, client, audience and org. Tokens never go to stdout, logs or error messages.
- Concurrent `getAccessToken` calls in one process share one refresh.

Errors:

| Class | Meaning |
| --- | --- |
| `DeviceLoginError` | `code`: `expired_token`, `access_denied`, `timeout` (the `expires_in` deadline) or `failed` |
| `LoginRequiredError` | no stored session, or the refresh token was rejected (`invalid_grant`): run `deviceLogin` again |
| `TokenRefreshError` | transient refresh failure (network, 5xx, 429): the session is kept, retry later |
