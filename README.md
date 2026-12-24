<!--
SPDX-FileCopyrightText: 2026 Kai Ole Hartwig <mail@ole-hartwig.eu>
SPDX-License-Identifier: MIT
-->

# koh/sylius-mcp-oauth

OAuth 2.1 authorization server for MCP clients on Sylius: dynamic client
registration, mandatory PKCE, and the discovery metadata an agent needs to find
its way in.

Access is **delegated, never autonomous**. A token always represents a human
administrator, and an agent reaches exactly what that administrator may reach.
If nobody authorises the agent, no token exists.

## Install

```bash
composer require koh/sylius-mcp-oauth
```

```php
// config/bundles.php
Koh\SyliusMcpOAuth\KohSyliusMcpOAuthBundle::class => ['all' => true],
```

```yaml
# config/routes/koh_agent.yaml
koh_mcp_oauth:
    resource: '@KohSyliusMcpOAuthBundle/config/routes.php'
```

```yaml
# config/packages/security.yaml
security:
    firewalls:
        mcp:
            pattern: ^/_mcp
            stateless: true
            provider: sylius_admin_user_provider
            # Sylius's EnabledUserChecker, tagged for this chain by the bundle:
            # a disabled administrator's agent is refused like the person.
            user_checker: security.user_checker.chain.mcp
            custom_authenticators:
                - Koh\SyliusMcpOAuth\Security\McpAccessTokenAuthenticator
            entry_point: Koh\SyliusMcpOAuth\Security\McpAccessTokenAuthenticator
        # …the admin and shop firewalls follow; /mcp/oauth/ must not be
        # caught by a stateful one.

    access_control:
        # Without this rule a request with no Authorization header passes the
        # mcp firewall anonymously: the authenticator only runs when a Bearer
        # token is present. The rule is what turns "no token" into a 401.
        - { path: ^/_mcp, role: ROLE_ADMINISTRATION_ACCESS }
        # Discovery, registration, token and revocation are public by design.
        - { path: ^/mcp/oauth/, role: PUBLIC_ACCESS }
```

**The `access_control` rule for `^/_mcp` is not optional.** The firewall
alone does not refuse a request without a token.

**Disabling an administrator stops their agent.** The bearer authenticator
and the token endpoint both check the token's administrator with Sylius's
`EnabledUserChecker` (and, without Sylius's checker, with `isEnabled()`): a
disabled account answers 401 at `/_mcp`, and its refresh token answers
`invalid_grant` and ends the refresh-token family. The bundle tags the checker
for `security.user_checker.mcp`, so the firewall line above is all an
installation adds; the authenticator checks even without it. Disabling does
not delete the access tokens: they stay refused while the account is off and
work again until they expire if it is re-enabled. To end an agent session for
good, revoke the tokens under `/admin/mcp/access-tokens` as well.

The entity mapping and, from 3.0, the bundle's migrations register themselves
— no `doctrine.yaml` or `doctrine_migrations.yaml` edit needed. Run
`bin/console doctrine:migrations:migrate` after upgrading.

## Endpoints

| Path | Purpose |
|---|---|
| `/.well-known/oauth-authorization-server` | RFC 8414 metadata, incl. `agent_auth` |
| `/.well-known/oauth-protected-resource/_mcp` | RFC 9728 metadata of the MCP endpoint, at the §3.1 path-inserted location of `resource_path`; any other suffix is 404. The 401 challenge (`resource_metadata`), the api-catalog and auth.md name this URL |
| `/.well-known/oauth-protected-resource` | the same document, only while nothing else speaks for the domain — see `root_protected_resource` |
| `/mcp/oauth/register` | RFC 7591 dynamic client registration (deprecated by MCP 2026-07-28, kept for older clients) |
| `/mcp/oauth/token` | token endpoint; also RFC 8693 token exchange for the portal gateway when `portal_exchange` is configured |
| `/mcp/oauth/revoke` | revocation |
| `/admin/mcp/authorize` | consent — deliberately under `/admin` |
| `/admin/mcp/access-tokens` | token overview and revocation in the Sylius admin |
| `/mcp/oauth/agent/identity` | auth.md `identity_endpoint` (agent registration) |
| `/mcp/oauth/agent/identity/claim` | auth.md `claim_endpoint` |
| `/admin/mcp/claim` | auth.md `verification_uri` — an administrator claims an agent here |
| `/admin/mcp/portal-links` | portal account links (only with `portal_exchange` configured) |

`/authorize` sits under `/admin` so the admin firewall covers it: consent
requires a signed-in administrator. Every redirect back to the client — the
code and every error — carries `iss` (RFC 9207), the metadata's `issuer`; the
metadata says so with `authorization_response_iss_parameter_supported: true`. Everything else is public, because a client
cannot authenticate before it has registered.

## Configure

```yaml
# config/packages/koh_mcp_oauth.yaml
koh_mcp_oauth:
    resource_path: '/_mcp'
    root_protected_resource: auto   # auto | serve | yield
    access_token_ttl: 3600
    allowed_redirect_uris:
        - 'https://claude.ai/api/mcp/auth_callback'
        - 'http://127.0.0.1/callback'
        - 'http://localhost/callback'
```

### `authorization_server`

For a shop whose admin has a host of its own. The administrator signs in and
consents on the admin host only, while clients keep `https://shop.example/_mcp`
as their server URL.

```yaml
koh_agent:
    request_hosts: 'admin.shop.example'
koh_mcp_oauth:
    authorization_server:
        host: 'admin.shop.example'
        resource_hosts: 'shop.example'   # commas or spaces; the channel host names
```

- The RFC 9728 metadata of every named host lists `https://admin.shop.example`
  as its authorization server, and `issuer` and all endpoints of the RFC 8414
  metadata are on that host. `iss` in the authorization response is the same.
- That server issues tokens for the `/_mcp` of the named hosts, over https, and
  for nothing else (`invalid_target`). The list comes from this setting, never
  from the request. A channel that is not listed stays its own authorization
  server.
- A token is accepted only at the endpoint it was issued for. A client that
  sends no `resource` gets a token for all named endpoints, because nothing
  says which of them it came from.
- Existing tokens and refresh tokens stay valid and keep their audience.
- An empty `host` is the default: every host is its own authorization server.
  A value that is not a host name fails the container build. If it comes from
  an environment variable, or `resource_hosts` is empty while `host` is set,
  the setting is off and an error is logged.

The admin host must serve `/.well-known/oauth-*`, `/mcp/oauth/*` and
`/admin/mcp/*` to clients. Switch the setting on before a reverse proxy
redirects `/admin/mcp/authorize` from the shop to the admin host, and wait five
minutes in between: clients may cache the metadata that long, and one that
still expects the shop as issuer refuses the answer. Clients that registered
dynamically register again at the new issuer; clients with a metadata document
URL need not.

### `root_protected_resource`

RFC 9728 §3.1 inserts the resource's path after the well-known prefix, so
the MCP endpoint is described at `/.well-known/oauth-protected-resource/_mcp`
and the bare `/.well-known/oauth-protected-resource` describes the origin.
MCP clients find the former through `resource_metadata` in the 401 challenge
(MCP authorization 2026-07-28). A Personal Agent reads the latter for the
domain's issuer (Poppy 1.0, section 3.2).

`auto` (default) answers the bare URI only while `koh/sylius-poppy`
(`KohSyliusPoppyBundle`) is not registered; with it, the Poppy route answers.
`serve` always answers it, `yield` never does. The path-inserted document is
served in every mode.

### `allowed_redirect_uris`

The only redirect URIs a client may register and be sent to. Registration is
open (public clients, no secret), so this list is what stops anyone from
registering a client whose redirect points at their own server and phishing an
administrator's consent.

- **Exact string match** (OAuth 2.1 §2.3.1): no prefix, no wildcard, no case
  folding. `https://client.example/cb` does not admit `https://client.example/cb/`,
  `…/cb?x=1` or `https://client.example:8443/cb`.
- **Loopback** (`http://127.0.0.1`, `http://[::1]`, `http://localhost`): the
  port is ignored, because native clients pick one at request time
  (RFC 8252 §7.3). Everything else — host spelling, path, query — must match.
  `127.0.0.1` does not admit `localhost`; list each form your clients use.
  RFC 8252 §8.3 prefers the IP literal; `localhost` is accepted because common
  MCP clients register it.
- **Private-use schemes** (`com.example.app:/cb`) only when listed.
- **Empty list: nothing is allowed.** Every registration is refused with
  `invalid_redirect_uri` (RFC 7591). There is no implicit loopback or HTTPS
  default.
- The list is checked at registration **and again at `/authorize`**, so
  removing an entry stops already-registered clients from receiving codes at
  that URI. They get an on-site error page (`invalid_request`), never a
  redirect.
- Entries are validated when the container is built: plain `http` off
  loopback, fragments, and schemes such as `javascript:` fail the build.

### Client ID Metadata Documents

MCP authorization 2026-07-28 prefers [Client ID Metadata
Documents](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration.md#client-id-metadata-documents)
over registration: the client's `client_id` is an https URL, and the JSON
document at that URL describes it. The metadata advertises
`client_id_metadata_document_supported: true`; registration stays available.

- **URL:** https, a host name (no IP literal), a path, no user info, fragment
  or dot segments, at most 191 characters.
- **Fetch (SSRF guard):** the host is resolved first and every address must be
  globally routable — no loopback, private, link-local (cloud metadata),
  CGNAT, unique-local or reserved range; the connection is pinned to the
  checked address. No redirects, 3 s timeout, 5 s overall, 16 KiB. The fetch
  happens only at `/authorize` (an administrator is signed in) and when a
  valid code is redeemed — never for an anonymous caller.
- **Document:** `client_id` equal to the URL, `client_name`, `redirect_uris`;
  public clients only (`token_endpoint_auth_method` `none` or absent, no
  secret).
- **Cache:** per the response's `Cache-Control` (`no-store`/`no-cache`/
  `max-age=0` not cached, `max-age` at most a day), five minutes without one;
  a failure is remembered for a minute.
- **Redirect URIs** must be in the document **and** on `allowed_redirect_uris`.
- **Proxy:** `KOH_MCP_METADATA_PROXY` (an `http://` or `https://` URL), when
  set, carries the fetch as a `CONNECT` for every host; `NO_PROXY` is ignored
  and `HTTPS_PROXY` is never used, because on an egress proxy that port admits
  only listed hosts and a client's host is whatever the client names. Point it
  at a proxy port that refuses non-public destination addresses itself: the
  pin to the checked address cannot survive a proxy, which resolves again. The
  address check above still runs first. Unset, the fetch connects directly
  (pinned, environment proxies disabled); a malformed value fails closed.

```yaml
koh_mcp_oauth:
    client_id_metadata_documents:
        enabled: true            # false: URL client ids refused, not advertised
        allowed_hosts: []        # e.g. ['claude.ai']; empty: any public host
```

### `access_token_ttl`, `refresh_token_ttl` and `refresh_family_ttl`

`access_token_ttl`: lifetime in seconds of access tokens (default `3600`,
minimum `60`). `expires_in` in the token response carries the same value.

`refresh_token_ttl`: lifetime of a refresh token (default `1209600`, 14
days; `0` issues none). With refresh tokens the access token can stay short
without hourly re-consent. Every refresh spends the refresh token and returns
a new pair. **A spent refresh token presented again revokes the whole
authorization** — every refresh and access token descended from it — because
one of the two parties holding it is not the client (OAuth 2.1 §4.3.1). The
client then runs the authorization flow again. A refresh may narrow the scope,
never widen it. Revoking a refresh token at `/mcp/oauth/revoke` revokes its
family.

`refresh_family_ttl`: how long one consent can be renewed by refreshing
(default `7776000`, 90 days; `0` sets no end). Rotation renews the token, not
the consent: a refresh against an older authorization answers `invalid_grant`,
and the client runs the authorization flow again. Authorizations from before
this setting existed are counted from the creation of their current refresh
token. Needs the migration `Version20261224090000`.

### Scopes

| Scope | Grants |
|---|---|
| `mcp:read` | the read tools and resources |
| `mcp:write` | the write tools, and reading |
| `mcp` | both — what every token meant before 3.0 |

This server issues the scopes; koh/sylius-mcp enforces them per tool. A client
that requests none gets `default_scopes` (default `[mcp]`). The 401 challenge of
`/_mcp` names the same `default_scopes` (`WWW-Authenticate: Bearer
resource_metadata="…", scope="mcp"`), which an MCP client requests first; a
refused token adds `error="invalid_token"` (RFC 6750 §3.1). A token whose
scope does not cover a tool is answered by koh/sylius-mcp with `403
insufficient_scope`. The facts about a
token reach the MCP server as security-token attributes (`koh_mcp.token_id`,
`koh_mcp.client_id`, `koh_mcp.scopes`, `koh_mcp.audience`).

### Audience binding (RFC 8707)

Every authorization is bound to the MCP endpoint (`resource_path` on the
channel's URL — the `resource` of the RFC 9728 metadata). A client may send
`resource` at `/authorize` and at the token endpoint; any other value fails
with `invalid_target`. A client that sends none gets a bound token anyway.
With a separate admin host see `authorization_server`.
`/_mcp` refuses a token bound to another resource (MCP authorization
2026-07-28: a server MUST validate that a token was issued for it).
`mcp:token:create` binds its token too — to `--resource`, or else the endpoint
of the default channel.

Tokens without audience — from before 3.0, or CLI tokens from before 3.8 — are
accepted only until `unbound_tokens_accepted_until` (default `2027-02-01`,
midnight UTC) and refused afterwards. While they are accepted, each one logs a
warning once per process naming the token id, its name and client, so the
integrations that need a new token show up in the log before the date. `null`
ends the grace at once:

```yaml
koh_mcp_oauth:
    unbound_tokens_accepted_until: null   # or '2027-01-15'
```

### Rate limits and CORS

```yaml
koh_mcp_oauth:
    rate_limits:
        register: { limit: 10, interval: '1 hour' }   # per client address; 0 = off
        token: { limit: 30, interval: '1 minute' }    # per client address
        mcp: { limit: 300, interval: '1 minute' }     # per credential on /_mcp
    cors_allowed_origins:
        - 'https://inspector.example.com'           # browser-based MCP clients only
```

Registration is open by design, so it is limited per address; the token
endpoint is limited against guessing. Over the limit: `429` with
`Retry-After`. The limits key on the client address — set
`framework.trusted_proxies` behind an ingress, or every request shares the
proxy's address and one budget.

`mcp` limits requests to the MCP endpoint per credential, not per address: a
leaked token is throttled wherever it is used from, and agents that share an
egress address (a hosted connector) do not share a budget. The key is the
authorisation the token came from — every access token from one consent,
refreshed or not, spends the same budget — or the token's id for CLI tokens;
never the bearer value. The default, 300 requests in a sliding minute (5 per
second sustained), is far above what an agent working through tools sends and
caps a stolen token at 18,000 calls an hour instead of as many as the server
answers. Requests without a valid token are answered `401` by the firewall
and are not counted. The limiter state lives in `cache.app`; with more than
one replica that pool must be shared (Redis, for example), or each replica
keeps its own budget.

`/auth.md` and the `agent_auth` metadata state these limits as configured; a
limit set to `0` is not mentioned.

The token, registration and revocation endpoints no longer answer
`Access-Control-Allow-Origin: *`; only listed origins get CORS headers.
Server-side clients (Claude's connectors, Claude Code) send no `Origin` and are
unaffected. The discovery documents stay public with `*`.

### Client address per token

Each access token records the address it was issued to and the address of its
last use on `/_mcp` (`created_ip`, `last_used_ip`) — for the audit trail and
the token overview, not as a binding: clients move between networks.

### Consent screen and translations

The bundle ships `@KohSyliusMcpOAuth/oauth/authorize.html.twig`. Override it
the Symfony way, at
`templates/bundles/KohSyliusMcpOAuthBundle/oauth/authorize.html.twig`. An
override must keep the `POST` to `path('mcp_oauth_authorize')`, the
`_csrf_token` field built from `csrf_token(csrf_id)`, and every entry of
`query` as a hidden field.

All user-facing text lives in the `koh_mcp_oauth` translation domain. English
and German catalogues ship with the bundle; add
`translations/koh_mcp_oauth.<locale>.yaml` in the application for other
languages or to change the wording. Without a translator, the error pages fall
back to English.

The consent and error pages are sent with `X-Frame-Options: DENY`,
`frame-ancestors 'none'` and `Cache-Control: no-store`.

## Three details worth knowing

### URLs come from the channel, not the request

TLS usually terminates at an ingress, and without `framework.trusted_proxies`
the request reports the internal host. In an issuer that is not cosmetic: a
client that compares the issuer against the one it discovered will reject the
token. The metadata is built from `AgentContext` instead — see
`koh/sylius-agent-contracts`.

### Agent registration (auth.md)

The bundle implements the registration profile of
[auth.md v0.6.0](https://github.com/workos/auth.md) for `anonymous` and
`service_auth`, and declares exactly that in `agent_auth`:
`identity_endpoint`, `claim_endpoint`, `identity_types_supported:
["anonymous", "service_auth"]` and `skill` (`/auth.md`, served by
`koh/sylius-auth-md`). The token endpoint accepts the claim grant
(`urn:workos:agent-auth:grant-type:claim`) and the RFC 7523 jwt-bearer grant;
both are listed in `grant_types_supported`.

What it does **not** do: accept ID-JAGs (`identity_assertion` — no identity
provider is trusted, so the type is not declared; a request answers
`issuer_not_enabled`) and receive security events (no `events_endpoint`).

The security model stays *delegated, never autonomous*:

- `pre_claim_scopes` is empty. An unclaimed registration cannot be exchanged
  for any token (`invalid_scope`), so it never reaches `/_mcp`.
- Only an administrator signed in to the admin can claim, at `/admin/mcp/claim`
  (the `verification_uri`), by typing the six-digit code the agent shows. If
  the agent named an email (`service_auth`, or `email` at the claim endpoint),
  only that administrator can. Claiming grants `default_scopes`, acting as
  that administrator.
- Short windows: the claim window (`claim_ttl`, default 1 hour), the user code
  (10 minutes, five wrong entries end the attempt), the post-claim assertion
  (`assertion_ttl`, default 1 day). Claim tokens, attempt tokens and user codes
  are stored hashed and spent on use; the claim grant hands out its token once.
- Registration and claim attempts are limited per client address
  (`rate_limits.identity`, default 10 per hour; set `framework.trusted_proxies`
  behind an ingress).
- Revoking an agent's token under `/admin/mcp/access-tokens` also revokes its
  registration; a disabled administrator's agent gets `invalid_grant`.

The assertion is an HS256 JWT keyed from `kernel.secret`; only this server
issues and verifies it.

```yaml
koh_mcp_oauth:
    agent_registration:
        enabled: true        # false: no endpoints, agent_auth declares only `skill`
        claim_ttl: 3600
        assertion_ttl: 86400
    rate_limits:
        identity: { limit: 10, interval: '1 hour' }
```

It needs the migration `Version20261105120000` (table
`app_mcp_agent_registration`): run `bin/console doctrine:migrations:migrate`.
The claim page is `@KohSyliusMcpOAuth/agent/claim.html.twig`, overridable like
the consent screen.

### The `agent_auth` block is aggregated, not hard-coded

It is built from every registered `AuthMethodDescriptorInterface`, so another
bundle that accepts a further registration type adds it without either bundle
knowing the other exists. The same descriptor feeds `/auth.md`, so
the prose and the machine-readable metadata cannot drift apart.

## Token overview in the admin

`/admin/mcp/access-tokens` (sidebar: *Configuration → MCP tokens*) lists the
signed-in administrator's access tokens: client, scopes, issued (with
address), last used (with address), expiry and status. **Revoke** ends the
token at once; a token from a refresh-token family takes the family with it,
so the client cannot refresh it back. The page sits behind the admin firewall
and needs `ROLE_ADMINISTRATION_ACCESS`; revocation is a CSRF-protected POST.

```yaml
koh_mcp_oauth:
    admin:
        menu: true                                 # false: no sidebar entry (e.g. the application has its own)
        overview_role: ROLE_MCP_TOKEN_ADMIN        # sees and revokes every administrator's tokens (default: nobody)
```

An application that already has its own token page at `/admin/mcp/tokens`
keeps it; this one lives next to it.

The template is `@KohSyliusMcpOAuth/admin/tokens.html.twig`, overridable at
`templates/bundles/KohSyliusMcpOAuthBundle/admin/tokens.html.twig`. It renders
inside the base admin layout without the sidebar.

## Portal token exchange (RFC 8693)

The platform's customer portal runs an MCP gateway that acts in this shop
**as the person**, never with a shared credential. Per call it exchanges a
short subject token it signed for that person for a five-minute access token
of the person's own Sylius administrator account. The account is found
through an **account link** the administrator created in the admin. The
protocol is the TYPO3 target's (`typo3-mcp-server`,
`Documentation/Architecture/PortalTokenExchange.md`) with two paths changed:
the token endpoint is `/mcp/oauth/token`, the resource `<audience>/_mcp`.
The reasoning is in the handbook (customer portal stage 3; threat model
*portal MCP gateway*, THR-PMG-015 to -019, -026, -027, -029).

Off unless configured completely. Every key can come from the environment
instead; a non-empty variable wins over the YAML, so the platform's GitOps
repository is the source of truth:

```yaml
koh_mcp_oauth:
    portal_exchange:
        issuer: 'https://portal.example.org'          # MCP_PORTAL_ISSUER
        jwks_uri: 'https://portal.example.org/jwks'   # MCP_PORTAL_JWKS_URI (https, no redirects, 64 KiB, cached 10 min)
        jwks: ''                                      # MCP_PORTAL_JWKS (pinned JSON; wins over jwks_uri)
        audience: 'https://shop.example.com'          # MCP_PORTAL_AUDIENCE (the channel's base URL)
        organisation: 'org-4711'                      # MCP_PORTAL_ORGANISATION (or tenant, or both)
        tenant: ''                                    # MCP_PORTAL_TENANT
        client_spiffe_id: 'spiffe://…/sa/portal-app'  # MCP_PORTAL_CLIENT_SPIFFE_ID
        client_identity_header: X-Koh-Client-Spiffe-Id
        client_identity_proof_env: MCP_PORTAL_CLIENT_IDENTITY_PROOF   # env var with the proxy's proof secret, 32+ characters
    rate_limits:
        exchange: { limit: 300, interval: '1 minute' }   # every exchange comes from the proxy's address
```

Run the migration `Koh\SyliusMcpOAuth\Migrations\Version20261206120000`
(tables `app_mcp_portal_link`, `app_mcp_portal_jti`; columns
`portal_link_id`, `exchange_id`, `act` on `app_mcp_access_token`).

**Client authentication.** There is no `client_id`. The request must carry
`X-Koh-Client-Spiffe-Id` (the gateway certificate's single URI SAN) and
`X-Koh-Client-Identity-Proof` equal to the secret in
`MCP_PORTAL_CLIENT_IDENTITY_PROOF`, each exactly once; the identity must
equal `client_spiffe_id`. Only the mTLS proxy's internal listener sets the two
headers, and its public site must remove both from every request — do not set
the proof secret before that stripping is live. Another transport implements
`Koh\SyliusMcpOAuth\Security\ClientIdentity\VerifiedClientIdentityProvider`
and aliases the interface to its service.

**The exchange.** `POST /mcp/oauth/token` with
`grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
`subject_token`, `subject_token_type=urn:ietf:params:oauth:token-type:jwt`,
`resource=<audience>/_mcp` and `scope` (`mcp:read`, `mcp:write`; empty means
`mcp:read`; anything else, the broad `mcp` included, is `invalid_scope`).
Subject tokens are `typ: mcp-subject+jwt`, ES256, ES384 or RS256 with a
`kid`, at most 60 s, single-use `jti`, with `act {sub, grant, client_id}`.
The answer is a Bearer token for 300 s, bound to `<audience>/_mcp`, without
refresh token, with scope = requested ∩ the subject token's `scope` ∩ the
link's ceiling. Errors carry the OAuth error code and a fixed description;
which check failed is logged (`koh_mcp_oauth.token_exchange`, with `reason`).
The grant appears in `grant_types_supported` only while configured.

**Every use** of an exchanged token re-checks that its link is active (not
removed, not expired), that the exchange is still configured and that the
administrator may sign in. The security token carries
`koh_mcp.act`, `koh_mcp.exchange_id` and `koh_mcp.portal_link` beside the
existing attributes, for koh/sylius-mcp's audit; its MCP rate limit counts per
link (`portal-link:<id>`).

### Account links in the admin

`/admin/mcp/portal-links` (sidebar: *Configuration → Portal account links*,
shown only while configured). The portal deep-links to
`/admin/mcp/portal-links?portalLinkRequest=<code>`; the screen checks the code
on arrival (nothing is stored), names the person and organisation, and links
only on **Link my account** (POST, CSRF), with `mcp:read` and, if ticked,
`mcp:write` as the ceiling. A link lasts twelve months; linking the same
portal identity again, from any account, replaces the previous link and ends
its tokens. Nobody links while impersonating another administrator
(`switch_user`). Every administrator lists and removes their own links;
`ROLE_ADMIN_FULL` sees and removes all. What an exchanged token may do is then
limited by the administrator's own roles, exactly as for a directly connected
token.

Order managers may link their own account. The controller requires
`ROLE_ADMINISTRATION_ACCESS`; an application that gates `/admin` by role in
`access_control` (first match wins) needs this line **above** its admin
catch-all:

```yaml
security:
    access_control:
        - { path: "%sylius.security.admin_regex%/mcp/portal-links", role: ROLE_ADMINISTRATION_ACCESS }
        # …
        - { path: "%sylius.security.admin_regex%", role: ROLE_ADMIN_FULL }
```

The template is `@KohSyliusMcpOAuth/admin/portal_links.html.twig`.

### Tests and threats

| Threat | Tests |
|--------|-------|
| THR-PMG-015 subject token forged, replayed or reused elsewhere | `PortalTokenExchangeTest`: `testALinkedPersonGetsAShortLivedTokenOfTheirOwnAccount`, `testARefusedSubjectTokenIsAnInvalidGrant`, `testASubjectTokenWorksOnce`, `testAWrongAlgorithmIsRefused`, `testAWrongResourceIsAnInvalidTarget`; `PortalJwtVerifierTest` (all) |
| THR-PMG-016 key rotation, retired key | `testATokenOfARetiredKeyIsRefused`; `PortalJwtVerifierTest::testAfterRotationATokenOfTheRetiredKidIsRefused`, `…DuringAP256ToP384Rotation…`; `PortalKeySetTest` |
| THR-PMG-017 link created by someone else, or outliving its purpose | `testWithoutAnActiveLinkThereIsNoToken`, `testALinkLastsTwelveMonths`, `testLinkingAgainReplacesThePreviousLink`, `testALinkRequestWorksOnceAndNotAsASubjectToken`, `testAnAdministratorRemovesOnlyTheirOwnLinks…`; `PortalLinkAdminControllerTest` (no session, impersonation refused, forged code, only POST, prefill and length checks) |
| THR-PMG-018 token of another organisation or tenant | `testARefusedSubjectTokenIsAnInvalidGrant` (another organisation), `testATenantBoundShopAcceptsOnlyItsOwnTenant`, `testALinkRequestOfAnotherTenantLinksNothing`, `testALinkRequestOfAnotherOrganisationOrAnExpiredOneLinksNothing` |
| THR-PMG-019 scope beyond grant or ceiling | `testTheScopeNeverExceedsTheLinkCeilingOrThePortalGrant`, `PortalLinkAdminControllerTest::testWriteIsOnlyGrantedWhenTicked` |
| THR-PMG-026 calls not attributable | `testTheExchangedTokenCarriesActorExchangeIdAndLinkForTheAudit`, `testErrorsSayNothingAboutWhichCheckFailed` |
| THR-PMG-027 feature left half-on | `testWithoutConfigurationTheGrantDoesNotExist`, `testTheGrantIsAdvertisedWhereItIsConfigured`, `PortalExchangeConfigurationTest`, `BundleConfigurationTest::testThePortalExchangeSettingsReachTheirServices` |
| THR-PMG-029 caller impersonates the gateway | `testAnExchangeWithoutTheGatewaysClientIdentityIsInvalidClient`, `testTheShippedProviderBelievesTheIdentityHeaderOnlyWithTheProxysProof`, `ClientIdentityTest` |

## Portal sign-in to the admin (OpenID Connect)

The customer portal can sign its members in to the Sylius admin: the button
**Mit findready.ai anmelden** on the login page, an account created just in
time, the portal role mapped to Sylius roles on every sign-in. Off unless
configured; the local form, passkey and every other login stay as they are
(break-glass).

**Flow.** `/admin/sso/start` keeps `state`, `nonce` and a PKCE verifier in the
session and sends the browser to the portal's authorize endpoint
(`response_type=code`, `scope=openid`, `code_challenge_method=S256`). The
portal comes back to `/admin/sso/callback`, where `PortalSsoAuthenticator`
takes the state back (once, at most ten minutes old), checks the `iss` the
portal adds to the redirect (RFC 9207), redeems the code at the
token endpoint with the PKCE verifier and a **private_key_jwt** client
assertion, and verifies the id_token: the portal's keys (the token exchange's
JWKS), `typ` JWT, `iss` = `MCP_PORTAL_ISSUER`, `aud` and `azp` exactly the
client id, `nonce`, `exp`, `org` and `tenant` equal to `MCP_PORTAL_ORGANISATION`
/ `MCP_PORTAL_TENANT`, `org_role` mapped (or a platform-team sign-in, below).
A refusal ends on the login page with one generic message; the reason goes to
the audit channel.

**Client authentication.** No shared secret. The assertion (`iss` = `sub` =
client id, `aud` = token URL, `jti`, 60 s) is signed with the key of the app's
tenant pod certificate (ES384 for the platform's P-384 keys) and carries the
certificate chain in `x5c`; the portal checks the chain against the tenant
signer's CA and the URI SAN against the SPIFFE ID it expects. Key and chain are
read from the files on every sign-in, so a rotated pod certificate is used at
once.

**Accounts.** Keyed by (issuer, subject) in `app_portal_sso_identity`, never
by e-mail or name: a portal person never lands in an existing local account.
A new account is `portal-<12 hex>` with an address under `.invalid` and a
password no hash matches. On every sign-in its roles are set to the role map's
(plus `ROLE_ADMINISTRATION_ACCESS`; default `owner` and `editor` →
`ROLE_ADMIN_FULL`, anything else refused) and its MCP portal link is created
if the person has none (`auto_link`, needs the token exchange configured; an
existing link of the person to another account is left alone). A portal
account signs in through the portal and nowhere else: every other login
(password form and API, passkey, remember-me, anything added later) is
refused before a credential is compared, a forgotten-password request for it
is answered like one for an unknown address (no token, no mail), and the
passkey enrolment endpoints answer 403 (matched by route and by the decoded
path). The MCP bearer token stays open to it, within the limits below.

**Platform team.** The portal's platform team (operations, support) signs in
without a membership in the organisation: an id_token with `operator: true`
and no `org_role`. It is accepted only when `amr` contains `hwk` (a passkey;
anything else is refused as `operator_not_passkey`), and then gives the same
kind of account, tied to the person's portal subject, with
`ROLE_ADMIN_FULL` (plus `ROLE_ADMINISTRATION_ACCESS`) whatever the role map
says, `operator` as the recorded portal role, and no MCP portal link. Roles
are set again on every sign-in, and every such sign-in is audited as
`portal_sso.operator_login`. The same person signing in later as a member
(a token with an `org_role`, with or without `operator: true`) gets the
member's mapped roles back. This is the behaviour of the TYPO3 backend
sign-in (owner decision 2026-12-20); the admission sits in one place,
`IdTokenValidator::admitOperator()`, where a per-customer portal flag
(allow or refuse the platform team) is to gate it later.

**Sessions.** 8 h from the sign-in, 60 min idle, no remember-me cookie
(`PortalSsoSessionGuard`, admin firewall only).

**Back-channel logout.** `POST /_portal/backchannel-logout` with a
`logout_token` (OpenID Connect Back-Channel Logout 1.0): only from the caller
caddy-proxy's internal listener attests as `MCP_PORTAL_CLIENT_SPIFFE_ID`, `typ`
logout+jwt, `aud` = client id, the BCL `events` member, no `nonce`, `jti` once
(a repeated delivery is answered 200 and changes nothing: the portal retries
anything but a 2xx).
It moves the person's epoch, and every session they hold here ends at its next
request; `sid` is optional, a token naming only `sub` (person-wide events)
does the same. It also revokes every MCP credential of the account: access
and refresh tokens (an MCP client authorised at `/admin/mcp/authorize`),
claimed agent registrations, and its portal links with the tokens exchanged
through them (the next portal sign-in creates the link again). Beyond that,
wherever the bundle checks that an administrator may act (the bearer
firewall, the refresh and agent grants, the token exchange), a portal
account's credential issued at or before the last logout is refused, and so
is any credential of a portal account switched off. Epoch, revocations and
spending the `jti` happen in one transaction: a failure answers 5xx and the
portal delivers again. The logout token carries no reason, so a removed member is not told
apart from a sign-out; their account keeps no way in (no password, no passkey,
no reset), and it is switched off — sessions, MCP links and all — as soon as
the portal answers a sign-in with an id_token whose role maps to nothing here.
An account switched off that way comes back with the next sign-in the portal
allows, but only if the bundle was what switched it off; one switched off by
an administrator in the admin stays off. Needs the migration
`Version20261208140000` as well.

**Step-up.** `PortalStepUp` has the person confirm one action afresh, for a
package or application that wants more than a session for it. The page computes
a binding (SHA-256 over what the person sees) and sends the browser to
`begin($session, $binding, $returnPath)`: the same flow with `prompt=login`, so
the portal always asks again. Members confirm with a passkey or a link by
e-mail, the platform team with a passkey only; the portal enforces that. The
callback accepts only the answer to that request, for the person signed in
here, with an `auth_time` not older than the request (5 s tolerance), and
returns to the page. The page's POST calls `consume($session, $binding)` with
the binding computed again from what is stored at that moment, and acts only on
`true`: once, within five minutes. It needs a portal session
(`isAvailable()`), changes neither the session nor its limits, and an ordinary
sign-in never counts. Audited as `portal_sso.step_up`, refusals as
`step_up_<reason>`.

**Audit.** Monolog channel `koh_portal_sso` (declared by the bundle; route it
like any audit channel): `portal_sso.login`, `jit_created`, `roles_changed`,
`operator_login`, `step_up`, `logout_received`, `session_ended`, `disabled`, `reenabled`, and
`portal_sso.refused` with `reason`.

### Configure the portal sign-in

Environment (a non-empty variable wins over the bundle key):

| Variable | Key | |
|---|---|---|
| `PORTAL_SSO_ENABLED` | `portal_sso.enabled` | `1` switches it on |
| `PORTAL_SSO_CLIENT_ID` | `client_id` | e.g. `<tenant>:sylius-admin` |
| `PORTAL_SSO_ISSUER` | `issuer` | optional; must equal `MCP_PORTAL_ISSUER` |
| `PORTAL_SSO_AUTHORIZE_URL` | `authorize_url` | https |
| `PORTAL_SSO_TOKEN_URL` | `token_url` | https |
| `PORTAL_SSO_REDIRECT_URI` | `redirect_uri` | as registered at the portal; default: the callback route as an absolute URL |
| `PORTAL_SSO_CLIENT_KEY_FILE` | `client_key_file` | default `/run/tls/app.key` |
| `PORTAL_SSO_CLIENT_CERT_FILE` | `client_cert_file` | default `/run/tls/app.crt` (chain, leaf first) |

Plus the portal trust of the token exchange (`MCP_PORTAL_ISSUER`,
`MCP_PORTAL_JWKS` or `_JWKS_URI`, `MCP_PORTAL_ORGANISATION` and/or
`MCP_PORTAL_TENANT`), and for the back-channel logout
`MCP_PORTAL_CLIENT_SPIFFE_ID` and the proxy proof. Bundle-only keys:
`role_map`, `auto_link`, `link_scopes`, `locale_code`, `provider_name`,
`session_max_lifetime`, `session_idle_timeout`, `firewall`. Run the migration
`Version20261208120000`.

`security.yaml`:

```yaml
security:
    firewalls:
        # Stateless, before every stateful firewall that would match it.
        koh_portal_backchannel:
            pattern: ^/_portal/backchannel-logout$
            security: false
        admin:
            # …
            custom_authenticators:
                - Koh\SyliusMcpOAuth\PortalSso\PortalSsoAuthenticator
    access_control:
        # Above the admin catch-all.
        - { path: "%sylius.security.admin_regex%/sso/", role: PUBLIC_ACCESS }
```

The button is hooked into `sylius_admin.security.login.page.content`
(`@KohSyliusMcpOAuth/admin/sso/_login_button.html.twig`) and shows only while
the sign-in is on.

## Issuing a token by hand

```bash
bin/console mcp:token:create admin@example.com --name "CI agent"
bin/console mcp:token:create admin@example.com --ttl-days 30
bin/console mcp:token:create admin@example.com --no-expiry
```

The raw token is shown once and never stored. A CLI token expires after
**90 days** unless `--ttl-days` sets another positive number of days. A token
that never expires needs `--no-expiry`, spelled out; the two options exclude
each other.

## Upgrading to 3.0

1. **Run the migrations.** 3.0 ships its first migration
   (`Koh\SyliusMcpOAuth\Migrations\Version20261003120000`): new columns on
   `app_mcp_access_token` and `app_mcp_authorization_code`, and the table
   `app_mcp_refresh_token`. The path is registered automatically.
2. **Add the `access_control` rule for `^/_mcp`** if the application does not
   have it (see *Install*).
3. **Browser-based clients** calling the token, registration or revocation
   endpoint from another origin must be listed in `cors_allowed_origins`.
4. **Refresh tokens are on by default** (14 days). Set `refresh_token_ttl: 0`
   to keep the 2.x behaviour. With refresh tokens, consider lowering
   `access_token_ttl` again.
5. Clients now see the scopes `mcp:read` and `mcp:write` in the metadata.
   Tokens with the scope `mcp` keep full access.

## Upgrading to 2.0

2.0 enforces settings that 1.x accepted and ignored. Both changes can lock
existing clients out, so read this before deploying.

1. **List every redirect URI your clients use** in `allowed_redirect_uris`.
   With the 1.x default of `[]` every registration — loopback included — is
   refused, and clients registered under 1.x get an error page at
   `/authorize` until their URI is listed. Look up what is registered today:

   ```sql
   SELECT client_name, redirect_uris FROM app_mcp_oauth_client;
   ```

   List only the ones you recognise.
2. **Tokens now live `access_token_ttl` seconds** (default one hour) instead
   of 90 days. Set it explicitly if you want something else, e.g.
   `access_token_ttl: 86400`. Tokens issued under 1.x keep their stored
   expiry.
3. **CLI tokens expire after 90 days** unless created with `--no-expiry`.
   Tokens minted under 1.x without `--ttl-days` have no expiry in the
   database and stay valid indefinitely. Review them, and give them an end
   date or revoke them:

   ```sql
   SELECT id, name, admin_user_id, created_at FROM app_mcp_access_token
    WHERE expires_at IS NULL AND revoked = 0;
   ```

4. **The consent template is now the bundle's.** 1.x rendered
   `mcp/oauth/authorize.html.twig` from the application; 2.0 renders
   `@KohSyliusMcpOAuth/oauth/authorize.html.twig`. Move a custom template to
   `templates/bundles/KohSyliusMcpOAuthBundle/oauth/authorize.html.twig`, or
   delete it to use the bundled one.
5. `OAuthServer::TOKEN_TTL_DAYS` is gone; read the lifetime from
   `koh_mcp_oauth.access_token_ttl`.

## Upgrading from an in-application implementation

If these classes previously lived in your `App\` namespace:

1. **Delete the originals.** Leaving `App\Entity\Mcp\McpAccessToken` in place
   maps two classes onto one table and the container fails to warm up. Doctrine
   has no way to exclude a subdirectory from an existing mapping.
2. Point `security.yaml` at `Koh\SyliusMcpOAuth\Security\McpAccessTokenAuthenticator`.
3. Replace the route definitions with the bundle's `config/routes.php`. **Route
   names are unchanged**, so redirect URIs already issued to registered clients
   keep resolving.
4. Run `bin/console doctrine:schema:validate --skip-sync`. It must report the
   schema in sync — that is the proof no migration is required. The entities
   keep their explicit table names (`app_mcp_access_token`,
   `app_mcp_authorization_code`, `app_mcp_oauth_client`), so live tokens survive
   the move.

## Decommission

Revoke outstanding tokens first (`/mcp/oauth/revoke`, or truncate
`app_mcp_access_token`) — removing the bundle stops them being *checked*, not
being valid elsewhere. Then drop the `composer require`, the bundle entry, the
route import, the firewall and the three tables.

## Security

Report vulnerabilities privately — see [SECURITY.md](SECURITY.md). Advisories
are published as CSAF 2.0 at <https://ole-hartwig.eu/.well-known/csaf/>.

The family threat model, covering this package, is at
<https://github.com/ohartwig/sylius-agent-ready/blob/main/docs/threat-model.md>.

## Licence

MIT — see [LICENSE](LICENSE).
