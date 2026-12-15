# Partner Card Control API

A .NET 10 ASP.NET Core API that lets an authorised partner platform **lock and unlock corporate
cards**. Built for the take-home exercise in [`starter/candidate-brief.md`](starter/candidate-brief.md).

The partner calls this API with an OAuth 2.0 access token and the card number encrypted as a compact
JWE. The API validates the token and the partner's entitlement, decrypts the card number, exchanges it
for a card token at the bank's tokenisation service, confirms the card really belongs to the corporate
named in the request, and then asks the card platform to lock or unlock it — passing through the person
who initiated the action so that the card platform's audit trail can answer "who locked this card, and
when?".

---

## 1. Assessment overview

| Requirement from the brief | Where it is implemented |
|---|---|
| Partner authentication: validate signature, issuer, audience, lifetime and the `CardControl.Write` app role | [`Infrastructure/Security/PartnerAuthenticationExtensions.cs`](src/CardControl.Api/Infrastructure/Security/PartnerAuthenticationExtensions.cs) |
| PAN arrives as a compact JWE (`RSA-OAEP-256` / `A256GCM`), decrypted with the bank's private key | [`Infrastructure/Security/JweDecryptor.cs`](src/CardControl.Api/Infrastructure/Security/JweDecryptor.cs), [`PemFileJweKeyProvider.cs`](src/CardControl.Api/Infrastructure/Security/PemFileJweKeyProvider.cs) |
| Entitlement: partner enabled for `CORP-1001` and `CORP-2002` only, held by this API | [`Services/Implementations/CorporateEntitlementService.cs`](src/CardControl.Api/Services/Implementations/CorporateEntitlementService.cs) + `Entitlements` configuration |
| PAN → card token at the tokenisation service, which is the only service that sees a PAN | [`Infrastructure/Clients/TokenisationClient.cs`](src/CardControl.Api/Infrastructure/Clients/TokenisationClient.cs) |
| Card lookup, corporate check, lock/unlock on the card platform | [`Infrastructure/Clients/CardPlatformClient.cs`](src/CardControl.Api/Infrastructure/Clients/CardPlatformClient.cs), [`Services/Implementations/CardControlService.cs`](src/CardControl.Api/Services/Implementations/CardControlService.cs) |
| Audit: `X-Initiating-User` passed to the card platform on every lock and unlock | [`Controllers/CardsController.cs`](src/CardControl.Api/Controllers/CardsController.cs) → `CardPlatformClient` |
| The raw PAN cannot reach logs or error responses | [`SensitiveBuffer.cs`](src/CardControl.Api/Infrastructure/Security/SensitiveBuffer.cs), [`CardControlException.cs`](src/CardControl.Api/Contracts/CardControlException.cs), [`CardControlExceptionHandler.cs`](src/CardControl.Api/Middleware/CardControlExceptionHandler.cs) |
| Tests | [`tests/CardControl.Tests`](tests/CardControl.Tests) — 178 tests, no stubs needed |

Nothing in `starter/` was changed.

### API contract

Two endpoints, both requiring a bearer token with the `CardControl.Write` role:

```
POST /api/v1/cards/lock
POST /api/v1/cards/unlock
```

**Request**

| Where | Field | Required | Rules |
|---|---|---|---|
| Header | `Authorization: Bearer <JWT>` | Yes | Access token for audience `api://card-control`, role `CardControl.Write` |
| Header | `X-Initiating-User` | Yes | 1–128 characters, no control characters, not blank. Trimmed, then passed to the card platform |
| Body | `encryptedPan` | Yes | Compact JWE, five base64url segments, 16–4096 characters |
| Body | `corporateId` | Yes | 1–64 characters, `[A-Za-z0-9][A-Za-z0-9._-]*`, matched **case-sensitively** against the entitlement list |

```json
{
  "encryptedPan": "eyJhbGciOiJSU0EtT0FFUC0yNTYiLCJlbmMiOiJBMjU2R0NNIiwia2lkIjoiYmFuay1kZXYtMSJ9.<encrypted-key>.<iv>.<ciphertext>.<tag>",
  "corporateId": "CORP-1001"
}
```

**200 OK** — the card as the card platform holds it after the operation:

```json
{
  "operation": "Lock",
  "cardToken": "ctok_8f3a1c2e9b7d4a01",
  "corporateId": "CORP-1001",
  "cardholderName": "Aroha Ngata",
  "maskedPan": "411111******1111",
  "status": "Locked",
  "updatedAt": "2026-11-21T10:13:42.356+00:00",
  "initiatingUser": "jane.smith@acme.example"
}
```

**Errors** — every failure is [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457) Problem Details
(`application/problem+json`) with a machine-readable `code` and a `traceId`, matching the style of the
bank's own stubs:

```json
{
  "type": "https://problems.cardcontrol.example/corporate-not-entitled",
  "title": "Forbidden",
  "status": 403,
  "detail": "This client is not entitled to manage cards for corporate 'CORP-3003'.",
  "instance": "/api/v1/cards/lock",
  "code": "CorporateNotEntitled",
  "traceId": "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
}
```

| Status | `code` | When |
|---|---|---|
| 400 | `InvalidRequest` | Missing/invalid field or header. Field-level messages in `errors`, keyed by the JSON name |
| 400 | `MalformedEncryptedPan` | Not a well-formed compact JWE (segment count, base64url, header JSON, segment sizes) |
| 400 | `UnsupportedEncryption` | `alg`/`enc` other than `RSA-OAEP-256`/`A256GCM`, or a `crit`/`zip` header |
| 400 | `UnknownEncryptionKey` | The `kid` is not a key this API holds |
| 400 | `EncryptedPanDecryptionFailed` | Any key-dependent failure: RSA unwrap, wrong CEK size, failed GCM tag |
| 400 | `InvalidPan` | The decrypted value is not a card number, or the tokeniser rejected it (Luhn) |
| 401 | `Unauthorized` | Missing, malformed, expired, wrongly-signed, wrong-issuer or wrong-audience token |
| 403 | `InsufficientPermissions` | Authenticated, but the token has no `CardControl.Write` role |
| 403 | `CorporateNotEntitled` | `corporateId` is not one this partner is enabled for |
| 404 | `CardNotFound` | No such card, **or** the card does not belong to the requested corporate (see §19) |
| 409 | `CardAlreadyLocked` / `CardNotLocked` | The card is already in the requested state |
| 422 | `CardCancelled` | The card is cancelled, so its lock state cannot change |
| 502 | `DownstreamError` | A bank service answered unexpectedly or unparseably |
| 503 | `ServiceUnavailable` | A bank service is unavailable or unreachable |
| 504 | `DownstreamTimeout` | A bank service did not answer within its timeout |
| 500 | `InternalError` | Unexpected fault. Nothing but the code and a trace id is returned |

Also: `404 ResourceNotFound`, `405 MethodNotAllowed`, `415 UnsupportedMediaType` for framework-level
problems, in the same shape.

---

## 2. Architecture and component responsibilities

```mermaid
flowchart LR
    partner["Partner platform"]
    idp["Mock identity provider<br/>:5090 (provided)"]
    api["Card Control API<br/>:5100"]
    tok["Tokenisation stub<br/>:5070 (provided)"]
    cards["Card platform stub<br/>:5080 (provided)"]

    partner -- "1. client credentials" --> idp
    partner -- "2. POST /api/v1/cards/lock<br/>Bearer + X-Initiating-User<br/>+ encrypted PAN" --> api
    api -. "JWKS / discovery" .-> idp
    api -- "3. PAN → card token" --> tok
    api -- "4. GET card<br/>5. lock / unlock (+ initiating user)" --> cards
```

| Component | Responsibility |
|---|---|
| `CardsController` | HTTP surface only: binding, declarative validation, mapping the domain result to the response |
| `CardControlService` | The workflow: entitlement → decrypt → tokenise → read card → corporate check → state change |
| `JweDecryptor` | RFC 7516 compact JWE parsing and header validation over .NET's `RSA` and `AesGcm` |
| `IJweKeyProvider` / `PemFileJweKeyProvider` | Resolves the bank's private key by `kid`. The seam a key vault or HSM would replace |
| `SensitiveBuffer` / `ScratchBufferWriter` | Own the decrypted PAN and the request body that carries it, and wipe both |
| `TokenisationClient` | The only component that can send a PAN anywhere |
| `CardPlatformClient` | Card lookup and lock/unlock, addressed by card token only. Maps the platform's codes |
| `CorporateEntitlementService` | The configured corporate allowlist |
| `ApiProblemDetails` / `CardControlExceptionHandler` | One error shape, written by one code path |

**Design notes worth calling out**

- **The order of the workflow is a security decision.** Entitlement is checked first, so a request for
  a corporate the partner does not hold costs no decryption and no downstream calls. The card is read
  and its corporate verified *before* any state change, so a cross-corporate attempt never reaches the
  card platform's lock endpoint.
- **The PAN is never a `string`.** It lives in a `SensitiveBuffer` that is wiped on disposal, is written
  straight into a pooled request body, and exists only inside one method
  (`CardControlService.ResolveCardTokenAsync`). Strings are immutable and cannot be wiped.
- **JWE failures are reported asymmetrically on purpose.** Structural problems get precise codes
  because they reveal nothing. Every key-dependent failure — RSA unwrap, wrong CEK length, failed
  authentication tag — collapses into one `EncryptedPanDecryptionFailed`, so the endpoint cannot be
  used as a decryption oracle.
- **Accepted algorithms are pinned as constants**, not taken from the header, so a caller cannot
  negotiate the API down to something weaker.
- **Lock and unlock are never retried.** The card platform audits *every* attempt, including rejected
  ones, so a blind retry would corrupt the trail that answers "who locked this card?". See §21.
- **No eager configuration reads.** Everything binds through `IOptions`, validated with
  `ValidateDataAnnotations().ValidateOnStart()`, so a missing setting stops start-up instead of failing
  the partner's first request. The JWE private key is loaded and size-checked at start-up too.

---

## 3. Prerequisites

- **.NET 10 SDK** (built and verified with `10.0.116`) — `dotnet --version`
- Nothing else. No database, no container, no local certificate.

Everything runs over plain HTTP locally; in production TLS is terminated at the AKS ingress (see §19).

---

## 4. Solution structure

```
CardControl.sln
├── src/CardControl.Api/
│   ├── Program.cs                         # composition and pipeline, ~50 lines
│   ├── Configuration/                     # options classes, all validated at start-up
│   ├── Contracts/
│   │   ├── ApiErrorCodes.cs               # the machine-readable error codes
│   │   ├── CardControlException.cs        # expected failures, carrying caller-safe detail
│   │   ├── Requests/CardControlRequest.cs
│   │   └── Responses/CardControlResponse.cs
│   ├── Controllers/CardsController.cs
│   ├── Infrastructure/
│   │   ├── CardControlServiceCollectionExtensions.cs
│   │   ├── Clients/                       # TokenisationClient, CardPlatformClient
│   │   ├── OpenApi/                       # security scheme, descriptions, examples
│   │   └── Security/                      # JWE, PAN buffers, JWT bearer + role policy
│   ├── Middleware/                        # problem details and the global exception handler
│   ├── Services/                          # ICardControlService + the workflow, entitlement
│   ├── appsettings.json                   # non-secret defaults
│   ├── appsettings.Development.json        # local overrides (dev key path, http metadata)
│   ├── appsettings.Example.json            # what a real environment must supply
│   └── CardControl.Api.http               # ready-made requests for VS / VS Code
├── tests/CardControl.Tests/
│   ├── Unit/                              # JWE, workflow, clients, entitlement, primitives
│   ├── Integration/                       # the API in memory: auth, workflow, contract
│   └── Support/                           # test JWE writer, stub handler, in-process bank, factory
├── starter/                               # the supplied kit, unmodified
└── .dev-keys/                             # generated locally, git-ignored, never committed
```

---

## 5. Configuration

All settings live in [`src/CardControl.Api/appsettings.json`](src/CardControl.Api/appsettings.json),
overridable by environment variables (`Section__Key`) or user secrets.

| Setting | Default | Meaning |
|---|---|---|
| `Authentication:Authority` | `http://localhost:5090` | OIDC authority; metadata and JWKS are read from it |
| `Authentication:Audience` | `api://card-control` | Required `aud` |
| `Authentication:RequiredRole` | `CardControl.Write` | Required application role |
| `Authentication:RoleClaimType` | `roles` | Claim carrying the roles (see the note below) |
| `Authentication:RequireHttpsMetadata` | `true` (`false` in Development) | Must stay `true` outside local development |
| `Authentication:ClockSkewSeconds` | `30` | Tightened from the 5-minute default |
| `Jwe:PrivateKeyPath` | *(Development only)* `../../.dev-keys/bank-dev-1.private.pem` | Bank private key (PKCS#8 PEM). Relative paths resolve against the content root |
| `Jwe:KeyId` | `bank-dev-1` | The `kid` the protected header must name |
| `Jwe:MaxCompactLength` / `MaxPayloadBytes` / `MinimumKeySizeBits` | `4096` / `64` / `2048` | Bounds on untrusted input and on the key |
| `Entitlements:AllowedCorporateIds` | `["CORP-1001","CORP-2002"]` | The corporates this partner may act on |
| `Tokenisation:BaseUrl` / `TimeoutSeconds` | `http://localhost:5070` / `5` | Tokenisation service |
| `CardPlatform:BaseUrl` / `TimeoutSeconds` / `Channel` | `http://localhost:5080` / `5` / `partner-app` | Card platform |

`Jwe:PrivateKeyPath` is deliberately **absent** from `appsettings.json`: outside Development it must be
supplied by the environment, and start-up fails with a clear message if it is not.
[`appsettings.Example.json`](src/CardControl.Api/appsettings.Example.json) shows what a real environment
provides.

> **The `roles` claim is the subtle part.** The identity provider follows Entra ID and issues
> application roles in the plural `roles` claim. With the default inbound claim-type map that claim is
> silently rewritten to the legacy `http://schemas.microsoft.com/ws/2008/06/identity/claims/role` URI,
> so a `RoleClaimType` of `roles` matches nothing and a correctly-entitled partner gets a **403**. This
> API sets `MapInboundClaims = false` so claims keep the names the provider issued. I hit exactly this
> on the first end-to-end run; there is a test for it (`AuthenticationTests`).

---

## 6. Generate the development key pair

Once, from the repository root:

```powershell
dotnet run starter/tools/jwe-tool.cs -- keygen --out .dev-keys
```

That writes `.dev-keys/bank-dev-1.private.pem` (the API's) and `.dev-keys/bank-dev-1.public.pem` (what
the partner encrypts with). `.dev-keys/` and `*.pem` are git-ignored — **no key material is committed**.

---

## 7–10. Run everything

Four terminals, all from the repository root.

```powershell
# Terminal 1 - mock identity provider
dotnet run --project starter/mock-identity-provider --urls http://localhost:5090

# Terminal 2 - tokenisation stub
dotnet run --project starter/tokenisation-stub --urls http://localhost:5070

# Terminal 3 - card platform stub
dotnet run --project starter/card-platform-stub --urls http://localhost:5080

# Terminal 4 - the Card Control API
dotnet run --project src/CardControl.Api --urls http://localhost:5100
```

Check everything is up:

```powershell
"5090","5070","5080" | ForEach-Object { Invoke-RestMethod "http://localhost:$_/healthz" }
Invoke-RestMethod http://localhost:5100/healthz
```

Interactive docs (Development only): **<http://localhost:5100/swagger>** — the OpenAPI document itself
is at `/openapi/v1.json`. Press **Authorize** and paste the access token from §11 to call the endpoints
from the browser.

---

## 11. Get a test access token

```powershell
$TOKEN = (Invoke-RestMethod -Method Post -Uri http://localhost:5090/oauth2/token -Body @{
  grant_type    = 'client_credentials'
  client_id     = 'partner-app'
  client_secret = 'dev-only-partner-app-secret'
  scope         = 'api://card-control/.default'
}).access_token
```

## 12. Generate an encrypted PAN

```powershell
$PAN_JWE = dotnet run starter/tools/jwe-tool.cs -- encrypt --key .dev-keys/bank-dev-1.public.pem 4111111111111111
```

## 13. Sample calls

```powershell
$headers = @{ Authorization = "Bearer $TOKEN"; 'X-Initiating-User' = 'jane.smith@acme.example' }
$body    = @{ encryptedPan = $PAN_JWE; corporateId = 'CORP-1001' } | ConvertTo-Json

# Lock
Invoke-RestMethod -Method Post -Uri http://localhost:5100/api/v1/cards/lock `
  -Headers $headers -ContentType 'application/json' -Body $body

# Unlock
Invoke-RestMethod -Method Post -Uri http://localhost:5100/api/v1/cards/unlock `
  -Headers $headers -ContentType 'application/json' -Body $body

# The audit trail the card platform recorded for it
Invoke-RestMethod http://localhost:5080/cards/ctok_8f3a1c2e9b7d4a01/audit | Format-Table at, action, outcome, initiatingUser, channel
```

A helper for the error cases below, since `Invoke-RestMethod` throws on non-2xx:

```powershell
function Invoke-CardControl($operation, $jwe, $corporateId, $token = $TOKEN, $user = 'jane.smith@acme.example') {
  $h = @{ 'X-Initiating-User' = $user }
  if ($token) { $h['Authorization'] = "Bearer $token" }
  try {
    Invoke-RestMethod -Method Post -Uri "http://localhost:5100/api/v1/cards/$operation" `
      -Headers $h -ContentType 'application/json' `
      -Body (@{ encryptedPan = $jwe; corporateId = $corporateId } | ConvertTo-Json)
  } catch {
    $_.Exception.Response.StatusCode.value__
    $_.ErrorDetails.Message
  }
}
```

## 14. Expected successful response

```json
{
  "operation": "Lock",
  "cardToken": "ctok_8f3a1c2e9b7d4a01",
  "corporateId": "CORP-1001",
  "cardholderName": "Aroha Ngata",
  "maskedPan": "411111******1111",
  "status": "Locked",
  "updatedAt": "2026-12-11T22:18:05.9579858+00:00",
  "initiatingUser": "jane.smith@acme.example"
}
```

Locking it again returns `409 CardAlreadyLocked`; unlocking it returns it to `Active`.

## 15. Run the automated tests

```powershell
dotnet test
```

**The tests need nothing started** — no stubs, no identity provider, no key files. 178 tests, about 11
seconds. To reset the stubs between manual runs:

```powershell
Invoke-RestMethod -Method Post http://localhost:5080/admin/reset   # cards, faults and audit
Invoke-RestMethod -Method Post http://localhost:5070/admin/reset   # ad-hoc PAN→token mappings
```

## 16. Test authentication failures

```powershell
# No token
Invoke-CardControl lock $PAN_JWE 'CORP-1001' -token $null        # 401 Unauthorized

# Garbage token
Invoke-CardControl lock $PAN_JWE 'CORP-1001' -token 'not.a.jwt'  # 401 Unauthorized

# Already-expired token (mock-only lifetime_seconds extension)
$EXPIRED = (Invoke-RestMethod -Method Post -Uri http://localhost:5090/oauth2/token -Body @{
  grant_type='client_credentials'; client_id='partner-app'
  client_secret='dev-only-partner-app-secret'; scope='api://card-control/.default'
  lifetime_seconds=-3600 }).access_token
Invoke-CardControl lock $PAN_JWE 'CORP-1001' -token $EXPIRED      # 401 Unauthorized

# Token for a different audience
$OTHER = (Invoke-RestMethod -Method Post -Uri http://localhost:5090/oauth2/token -Body @{
  grant_type='client_credentials'; client_id='partner-app'
  client_secret='dev-only-partner-app-secret'; scope='api://other-api/.default' }).access_token
Invoke-CardControl lock $PAN_JWE 'CORP-1001' -token $OTHER        # 401 Unauthorized

# Authenticated, but no CardControl.Write role
$READONLY = (Invoke-RestMethod -Method Post -Uri http://localhost:5090/oauth2/token -Body @{
  grant_type='client_credentials'; client_id='partner-readonly'
  client_secret='dev-only-partner-readonly-secret'; scope='api://card-control/.default' }).access_token
Invoke-CardControl lock $PAN_JWE 'CORP-1001' -token $READONLY     # 403 InsufficientPermissions
```

## 17. Test entitlement failures

```powershell
# A corporate the partner is not enabled for
$JWE_3003 = dotnet run starter/tools/jwe-tool.cs -- encrypt --key .dev-keys/bank-dev-1.public.pem 4000002500003155
Invoke-CardControl lock $JWE_3003 'CORP-3003'                     # 403 CorporateNotEntitled

# An entitled corporate, but the card belongs to the other one
$JWE_2002 = dotnet run starter/tools/jwe-tool.cs -- encrypt --key .dev-keys/bank-dev-1.public.pem 4012888888881881
Invoke-CardControl lock $JWE_2002 'CORP-1001'                     # 404 CardNotFound

# A card the platform holds with no corporate at all
$JWE_NULL = dotnet run starter/tools/jwe-tool.cs -- encrypt --key .dev-keys/bank-dev-1.public.pem 4000000000003220
Invoke-CardControl lock $JWE_NULL 'CORP-1001'                     # 404 CardNotFound

# Case matters: corporate ids are matched exactly
Invoke-CardControl lock $PAN_JWE 'corp-1001'                      # 403 CorporateNotEntitled
```

Confirm nothing was written to the card platform's audit trail for those attempts:

```powershell
Invoke-RestMethod http://localhost:5080/admin/audit
```

## 18. Test downstream failures (card platform fault injection)

```powershell
# Every /cards/* call returns 503
Invoke-RestMethod -Method Put -Uri http://localhost:5080/admin/faults `
  -ContentType 'application/json' -Body '{"latencyMs":0,"errorRate":1.0}'
Invoke-CardControl lock $PAN_JWE 'CORP-1001'                      # 503 ServiceUnavailable

# Slower than the client's 5s timeout
Invoke-RestMethod -Method Put -Uri http://localhost:5080/admin/faults `
  -ContentType 'application/json' -Body '{"latencyMs":8000,"errorRate":0}'
Invoke-CardControl lock $PAN_JWE 'CORP-1001'                      # 504 DownstreamTimeout

# Intermittent: 30% of calls fail
Invoke-RestMethod -Method Put -Uri http://localhost:5080/admin/faults `
  -ContentType 'application/json' -Body '{"latencyMs":0,"errorRate":0.3}'

# Clear faults and restore seed data
Invoke-RestMethod -Method Post http://localhost:5080/admin/reset
```

Stopping the tokenisation stub entirely (Ctrl+C in terminal 2) gives `503 ServiceUnavailable` for a
connection failure. All of these paths also have automated tests, so you do not have to do this by hand.

---

## 19. Security considerations and limitations

**What the API does**

- **Token validation is complete and pinned**: signature against the authority's JWKS, issuer,
  audience, `nbf`/`exp` with 30 seconds of skew, `RS256` only, `typ: JWT` only, and the
  `CardControl.Write` application role. `SaveToken` is off, so the raw bearer token never enters the
  authentication ticket. No signing key is ever configured locally.
- **A plaintext PAN cannot be submitted**: the contract requires five base64url JWE segments, so a bare
  card number is rejected by validation before any code sees it.
- **The PAN's lifetime is bounded**: decrypted into a buffer that is wiped on disposal, written to the
  tokenisation request from that buffer through a pooled writer that is also wiped, and gone before the
  card platform is called. It is never formatted into a string, a URL, a log message or an exception.
- **Only the tokenisation client can send a PAN.** `ICardPlatformClient` has no way to express one, and
  a test asserts that no card-platform request contains the PAN.
- **Logs are structured and deliberately sparse**: card tokens, corporate ids, the initiating user,
  status codes and downstream error codes — never the PAN, the ciphertext, the private key or request
  headers. HTTP logging is not enabled, so request bodies are never captured. Verified by scanning the
  log of a full end-to-end run for every seeded PAN (zero hits).
- **Error responses carry no internals.** An unexpected exception becomes a flat `500 InternalError`
  with a trace id; the exception, message and stack trace go only to the log. Validation messages never
  echo the submitted value — model-binding failures (malformed JSON, for instance) are replaced with a
  generic message because those exception messages can quote the input.
- **Untrusted input is bounded before work is done on it**: 32 KB request body cap, a JWE length cap, a
  decrypted-payload cap, and `crit`/`zip` headers refused outright.
- **Cross-corporate probing is blocked.** A card that is unknown, has no corporate, or belongs to a
  different corporate all return the same `404 CardNotFound`. A `403` would otherwise tell the partner
  "this card exists, just not for you", which is an enumeration oracle given the partner can encrypt
  any PAN it likes. The real reason is logged server-side with the card token and both corporate ids,
  so support can still diagnose a genuine misconfiguration. An entitlement failure on the *requested*
  corporate is a plain `403 CorporateNotEntitled`, because that reveals nothing the partner does not
  already know.

**Limitations, and what is deliberately out of scope**

- **No TLS locally.** Everything runs over HTTP because the starter kit does, and
  `RequireHttpsMetadata` is `false` in Development only. In production TLS terminates at the AKS
  ingress and `RequireHttpsMetadata` stays `true`; HSTS and redirection belong at the ingress.
- **The private key is a file on disk.** Fine for a dev key pair, wrong for production: that is why key
  resolution sits behind `IJweKeyProvider`, so it can be swapped for Key Vault or an HSM without
  touching the decryptor. There is no key rotation (one `kid`); rotation would mean resolving several
  `kid`s at once and accepting both during an overlap window.
- **No rate limiting or request-size quota per partner.** ASP.NET Core's rate limiter would be a few
  lines, but what the limits should be is a product decision.
- **Managed-memory wiping is best-effort.** `SensitiveBuffer` bounds the window, but the CLR can still
  copy a buffer during GC compaction. Eliminating that entirely needs pinned or native memory, which is
  disproportionate here.
- **No resilience policies.** See §21 — this is a deliberate choice, not an omission.
- **The decryption-oracle hardening is partial.** Timing differences between "RSA unwrap failed" and
  "GCM tag failed" remain observable in principle; constant-time behaviour across those paths was not
  attempted.
- **The stubs have no authentication**, as the brief says; in production they would sit behind mTLS in a
  service mesh, and this API would present a workload identity.

---

## 20. Assumptions and design decisions

The brief leaves the contract open ("how the encrypted PAN, corporate ID and action are carried … is up
to you"). These are the choices I made.

1. **Two action endpoints, not a PATCH of a status field.** `POST /api/v1/cards/lock` and
   `/unlock`. The action is an operation with an audit trail, not a resource field, and the card has no
   stable public identifier to address a resource by (the partner holds a PAN, not a card token).
2. **The version is in the path** (`/api/v1/`), the convention partners are most likely to expect.
3. **The initiating user is a header**, as the brief specifies, not a body field: it is request
   metadata, applies to every operation, and the brief names `X-Initiating-User` explicitly. It is
   **required** — the brief says the card platform must be able to answer who acted, so a request
   without it cannot be honoured. It is trimmed before use, and limited to 128 characters to match the
   card platform's own limit.
4. **`channel` is always `partner-app`.** The brief does not specify it; the card platform documents it
   as "the system the request came through", and every request to this API comes through the partner
   application. It is configurable (`CardPlatform:Channel`) rather than hard-coded.
5. **Corporate ids are matched case-sensitively.** They are opaque identifiers from the partner's
   records; accepting case variants would risk this API and the card platform disagreeing about which
   corporate a request named. `corp-1001` therefore gets a `403`.
6. **Already-locked is a `409`, not an idempotent `200`.** The card platform distinguishes the cases and
   audits the rejected attempt, so flattening it would hide information the partner should see. (A
   genuinely idempotent variant would need an idempotency key, which the brief does not mention.)
7. **A corporate/card mismatch is a `404`, not a `403`** — the anti-enumeration reasoning in §19.
8. **The response returns the card as the platform now holds it**, including `maskedPan` and
   `cardholderName`. The partner manages these cards and already knows both, and echoing the platform's
   masked form lets it confirm it acted on the card it meant to. The PAN is never echoed.
9. **Entitlement refusals are not in the card platform's audit trail.** The only way to write there is
   to actually request the state change, which is exactly what must not happen for a card outside the
   partner's corporates. Those refusals are logged here as structured warnings instead; in production
   they would also go to the bank's security event pipeline. This is the one place where "the card
   platform keeps the audit trail" and "refuse before acting" genuinely conflict, and I chose refusing.
10. **A decrypted payload is format-checked locally (12–19 digits) before it leaves the process**, so
    garbage never reaches a downstream service; the tokeniser remains the authority on validity
    (including Luhn).
11. **`IJweDecryptor.Decrypt` is synchronous.** It is CPU-bound cryptography with no I/O; wrapping it in
    a `Task` would add scheduling cost and no concurrency. Everything that does I/O is `async` with a
    `CancellationToken` threaded through.
12. **A custom authorization requirement instead of `RequireRole`.** The role name and claim type are
    configuration, and `RequireRole` would freeze them at registration time, before configuration is
    final (which also makes the API awkward to test). `ApplicationRoleAuthorizationHandler` reads them
    per request and states plainly which claim grants access.
13. **The classic `.sln` format**, not .NET 10's default `.slnx`, so the solution opens in any recent
    Visual Studio or Rider without a format upgrade.

---

## 21. Potential production improvements

In rough priority order:

1. **Resilience, carefully scoped.** `Microsoft.Extensions.Http.Resilience` with retry + circuit breaker
   on the **idempotent** hops only: `GET /cards/{token}` and `POST /tokens` (same PAN, same token).
   Lock and unlock must **not** be retried blindly — the card platform audits every attempt, so a retry
   after a timeout would either duplicate the audit entry or record an attempt that already succeeded.
   Doing it properly needs an idempotency key on the card platform's API, which is a conversation with
   that team. Today those calls have timeouts and clear 502/503/504 mapping instead.
2. **Key management and rotation.** Private key from Key Vault/HSM via workload identity; support
   multiple active `kid`s so the bank can rotate without an outage; publish the public JWKS for
   partners to fetch.
3. **Rate limiting and quotas per partner**, plus a request-size cap at the ingress.
4. **Observability.** OpenTelemetry traces and metrics (already instrumented implicitly via
   `Activity`), spans around each downstream hop, counters per error code, and alerts on 5xx and on
   entitlement refusals. The `traceId` in every error response is already the correlation handle.
5. **Security events to the bank's SIEM** for entitlement refusals, decryption failures and
   authorisation denials — the signals that matter if a partner's credentials are compromised.
6. **A per-request idempotency key** so a partner retrying a timed-out lock gets the original outcome.
7. **Entitlements from a store rather than configuration**, with caching and change notification, once
   more than one partner or a changing corporate list is in play. The `ICorporateEntitlementService`
   seam is already there.
8. **Contract tests against the real downstream services** (Pact or recorded contracts), so a change in
   the card platform's error codes fails this API's build rather than production.
9. **Load and soak testing** of the crypto path — RSA unwrap per request is the most expensive thing
   this API does, and worth measuring before committing to a pod budget.
10. **Health checks that mean something**: readiness that checks the key loaded and the downstream
    services are reachable, separate from liveness.

---

## 22. Time spent

2.5 Days

---

## 23. AI assistance disclosure

Claude Code (Anthropic) was used as an assistant throughout this exercise: for implementation,
the test suite and this documentation. It inspected the starter kit, wrote and iterated on the code,
ran the build, the test suite and the end-to-end verification against the supplied stubs, and diagnosed
failures along the way (the `roles` claim-mapping trap  and the Problem Details content-type
inconsistency were both found and fixed this way).

I reviewed and validated the final solution: the architecture and the design decisions in §20 are mine,
I checked the security-sensitive code — the JWE handling, token validation, entitlement enforcement and
PAN lifetime — line by line, and I verified the build, all 178 tests and the end-to-end behaviour
against the starter kit myself.
