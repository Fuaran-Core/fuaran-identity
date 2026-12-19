# Fuaran.Identity

`Fuaran.Identity` answers **who is on a connection** as pure data and total functions over an explicit clock.

**What this is not:** despite a similar name in the .NET ecosystem, `Fuaran.Identity` is **not** a user store with passwords, roles, claims administration, teams, multi-tenancy, directory synchronisation, or authorization policies. It stores no passwords and performs no authorization (`Fuaran.Policy` answers what an identified principal may do).

## What is in `Fuaran.Identity`

- **Subjects and disjoint canonical string forms (`Subject`, `SessionId`, `PrincipalForm`):**
  - A `Subject` pairs a non-empty `Issuer` and a non-empty `Id` within that issuer, with one injective string form `<issuer-utf16-length>:<issuer><id>` (always starting with an ASCII digit).
  - An anonymous visitor session (`SessionId`) has the canonical string form `anon:<session-id>` (always starting with `anon:`).
  - Both forms parse back without loss, never collide with one another, and never equal the empty string `""` returned for a refused decision.
- **Credentials, session records, and a closed refusal set (`Credential`, `SessionRecord`, `Refusal`, `Decision`):**
  - `Credential`: `None`, `Session`, `Bearer` (declared now for later token stages), or `Malformed`.
  - `Refusal`: closed union of `NonePresented`, `Malformed`, `Unknown`, `Revoked`, `Expired`, and `Idle`.
  - `Session.decide`: total decision function taking `(now, credential, record)` with no ambient clock reads. Revocation is decided before absolute expiry, and absolute expiry before the idle limit.
- **Pure record transition acts (`SessionRecord`):**
  - `issue`, `issueAnonymous`, `recordUse` (advances `LastUsedAt` and nothing else, never extending `ExpiresAt`), `replace` (mints a new session record for the same browser recording `Replaced = Some previous.Id`), and `revoke`. Every identifier and clock reading is passed in; the core draws no randomness.
- **Witness-record store seam (`StoreWitness`, `SessionStore`, `FlowStore`, `IdentityStore`, `MemoryStore`):**
  - Keyed witness record `{ Find; Put; Remove }` over `Async`, shared by session records and pending sign-in flow state, with a thread-safe in-memory implementation (`MemoryStore`).
- **Specification and portable verdict corpus (`spec/`, `corpus/`):**
  - `spec/SPECIFICATION.md` specifies the terms, string forms, check order, decision table, corpus schema, and framework-neutral web carriage adapter contract.
  - `corpus/decisions.json` and `corpus/string-forms.json` pin every refusal, boundary condition, and string-form non-collision pair across both .NET and Fable/Node.

## What is in `Fuaran.Identity.AspNetCore`

`Fuaran.Identity.AspNetCore` is the thin ASP.NET Core cookie session adapter over `Fuaran.Identity`, with every default closed:

- **Classified startup configuration (`AdapterOptions`, `ConfigClassification`, `SessionAdapter.classifyConfig`):** classifies host options into `Configured`, `SessionsOnly` (no sign-in configured; every `RequireSignedIn` path fails closed), or `Invalid` (collecting every defect and stopping startup before the host binds a port), logging the classification at startup.
- **One decision per request (`SessionAdapter.decide`, `SessionAdapter.decideAsync`):** reads the session cookie (`HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`), evaluates `Session.decide` against `SessionStore` once, persists `SessionRecord.recordUse`, and caches the decision and per-session form token on `HttpContext.Items`.
- **Anonymous sessions, sign-in, sign-out, and middleware (`UseFuaranIdentitySessions`):** mints 256-bit cryptographic session identifiers via `RandomNumberGenerator`, issues anonymous sessions on configured navigation paths, rotates session identifiers on `SessionAdapter.signIn` (removing the old record immediately and notifying `AdapterOptions.OnSessionReplaced` with `{ EndedSessionId; StartedSessionId }` when replacing an active prior session), revokes and clears cookies on `SessionAdapter.signOut` / `SessionAdapter.handleSignOut` / `SessionAdapter.revokeSessionAsync`, enforces `Sec-Fetch-Site`, `Origin`, and constant-time form anti-forgery checks, and returns zero-byte `401` or `403` refusal responses with reasons written only to `ILogger`.
- **Live-connection lifecycle (`ConnectionRegister`, `SessionAdapter.sweep`, `SessionAdapter.canPush`, `SessionAdapter.resolveConnectionPrincipal`):** records open connection closers by `SessionId` with zero transport coupling; closes a session's registered connections **before** clearing or rotating the session cookie and **before** writing the HTTP response (leaving other sessions of the same user untouched); counts open connections as active use during `sweep` up to `ExpiresAt`; checks liveness before server pushes via `canPush`; and encodes `(SessionId, principalString)` injectively as `s:<sid-len>:<session-id>|<principal-string>` (`trySplitConnectionPrincipal`) for single-string transport resolvers.

### One line per host seam

`Fuaran.Identity.AspNetCore` references `Fuaran.Identity`, `FSharp.Core`, and the ASP.NET Core shared framework alone, and takes zero dependency on downstream runtime libraries. Each of the four principal seams takes one line in the host:

```fsharp
// 1. Server-driven UI tier principal resolver (HttpContext -> string; "" when refused)
//    Use resolveConnectionPrincipal + trySplitConnectionPrincipal to bind live connections to SessionId as well as principal:
let resolvePrincipal : HttpContext -> string = SessionAdapter.resolveConnectionPrincipal

// 2. Remote MVU session principal (string option mapped to the host runtime's User case; None when refused)
let mvuPrincipal (ctx: HttpContext) = SessionAdapter.tryPrincipalString ctx |> Option.map User

// 3. RPC server host principal (parametric in the host's principal type, taking Decision directly)
let rpcPrincipal (ctx: HttpContext) : Decision = SessionAdapter.decide ctx

// 4. WebSocket actor transport access decision (Granted with principal string, or Denied when refused)
let wsAccess (ctx: HttpContext) = SessionAdapter.tryPrincipalString ctx |> Option.map (fun id -> Granted { Id = id }) |> Option.defaultValue Denied
```

## Dependencies

- `Fuaran.Identity` depends on `FSharp.Core` alone and ships its F# sources under `fable/` in the NuGet package for Fable compilation.
- `Fuaran.Identity.AspNetCore` depends on `Fuaran.Identity`, `FSharp.Core`, and the `Microsoft.AspNetCore.App` shared framework alone (.NET 10, no `fable/` sources).

## Verification

Requirements: PowerShell 7+, .NET SDK `10.0.203` (pinned in `global.json`), and Node 22+.

```powershell
pwsh ./run.ps1
```

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
