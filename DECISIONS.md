# Decisions

The architectural and design decisions of `Fuaran.Identity`, numbered in the order they were ruled. Later decisions that refine an earlier entry state the amendment explicitly.

## D1 — Chartered standalone authentication and session kernel (A1)

`Fuaran.Identity` is chartered from first principles as a small, standalone session and sign-in library for applications composed directly from independent runtime libraries, rather than extracted from an integrated application platform. Keeping the design chartered from clean types avoids importing tenant, role, or framework coupling.

## D2 — Name, repository, and Apache-2.0 licence (A2)

The library is named `Fuaran.Identity`, hosted in `Fuaran-Core/fuaran-identity` under the `Apache-2.0` licence. It pairs conceptually with `Fuaran.Policy`: `Fuaran.Identity` answers *who is on a connection*, while `Fuaran.Policy` answers *what that principal may do*. Because a well-known .NET framework of a similar name is a password and user-administration store, `README.md` opens by stating both what `Fuaran.Identity` is and what it is not.

## D3 — Authentication and sessions only (A3)

`Fuaran.Identity` covers session lifecycle and sign-in identity alone. Authorization, roles, teams, multi-tenancy, directory synchronisation, and user administration are excluded by charter and belong to policy or application layers.

## D4 — Three strictly separated layers (A4)

The architecture separates three concerns:

1. **Pure decision core (`Fuaran.Identity`)**: data types, injective string forms, total decision functions over an explicit clock, pure record transition acts, and a witness-record store seam. No HTTP context, cookie, header, redirect, system clock, or random number generator appears in the core.
2. **Sign-in flows as pure state machines**: each sign-in protocol (external OpenID Connect, emailed link, passkey) is modelled as pure state transitions emitting host effects for network I/O and message delivery.
3. **Web carriage adapters**: thin per-framework packages (beginning with ASP.NET Core) own cookies, headers, redirects, request-scoped decision caching, cross-site request checks, and live-connection lifecycle hooks.

At this commit `src` holds the first layer and the ASP.NET Core adapter of the third, whose sign-in act takes a subject the host has already verified; the sign-in flows of the second layer are a later stage, and `src` holds only the store seam for their pending state (`FlowStore<'state>`).

## D5 — Zero coupling to consumer runtimes and `FSharp.Core`-only core (A5)

`Fuaran.Identity` depends on `FSharp.Core` alone and ships Fable-compatible sources under `fable/`. Consumer runtimes (MVU state machines, server-driven UI hosts, RPC servers, WebSocket actor transports) take no package dependency on `Fuaran.Identity`, and `Fuaran.Identity` takes no dependency on them. They meet through `Decision` and the two disjoint canonical principal string forms:

- Authenticated subject: `<issuer-utf16-length>:<issuer><id>` (starts with an ASCII digit `'1'..'9'`).
- Anonymous session: `anon:<session-id>` (starts with `'a'`).

Because the first characters come from disjoint ASCII classes, no subject form can ever collide with an anonymous session form, and both parse back canonically.

## D6 — Opaque server-minted session identifiers behind a witness-record store seam (A6)

A session is identified by an opaque token minted by the host's cryptographic random source and passed into the core, with its state held in a `SessionRecord` behind `StoreWitness<'id, 'record>` (`Find`, `Put`, `Remove` returning `Async`). Revocation and expiry are immediate facts on the stored record rather than deferred until a stateless signed cookie expires. Pending sign-in flow state uses the exact same `StoreWitness` shape (`FlowStore<'state>`). How a durable store persists records (keyed table or append-only stream) remains open and outside the core seam.

## D7 — Ordered sign-in methods and permanent exclusion of passwords (A7)

Sign-in methods are ordered deliberately:

1. Anonymous visitor sessions and external OpenID Connect providers (authorization code with PKCE, state, and nonce).
2. Single-use emailed links (mail delivery as a host effect).
3. Passkeys over a dedicated WebAuthn implementation.

Passwords—and the credential storage, hashing, reset, and breach duties they entail—are permanently excluded. `Credential.Bearer` and `SessionMethod` (`Anonymous`, `Oidc`, `Link`, `Passkey`, `Custom`) are declared in the core union from `0.1.0` so later stages require no breaking union changes.

## D8 — Shared key table and signature verifier with `Fuaran.Policy` (A8)

When external OpenID Connect identity tokens and signed bearer tokens are verified in later packages, they will reuse `Fuaran.Policy`'s key table and signature verifier rather than introducing a duplicate key store or cryptographic verifier.

## D9 — Specification, formal proof model, and cross-host verdict corpus from the first release (A9)

Core session rules—missing or malformed credentials never admitting a subject, revocation taking precedence over every time limit, expiry monotonicity across all later clock readings, and disjointness of subject and anonymous string forms—are written down in `spec/SPECIFICATION.md`, pinned in `corpus/` across both .NET and Fable/Node in the repository gate, and paired with a machine-checked formal model before `0.1.0` is tagged.

## D10 — An open live connection counts as use up to the absolute expiry limit (AQ10)

When a visitor or signed-in user holds an open live connection (such as a server-driven event stream), active connection sweeps count as session use via `SessionRecord.recordUse`, advancing `LastUsedAt` so an engaged viewer is not refused on their next interaction by the idle limit. `SessionRecord.recordUse` updates `LastUsedAt` alone and never alters `ExpiresAt`; once the clock reaches `ExpiresAt`, the absolute limit terminates the session regardless of recent use.

## D11 — Formal session proof model on the Custard extraction leg and explicit claims ladder

The pure session decision kernel and canonical string forms (`Subject`, `SessionId`, `PrincipalForm`, `Credential`, `SessionMethod`, `SessionRecord`, the four pure record acts, `Refusal`, `Decision`, and `Session.decide`) are modelled in F\* (`proofs/SessionModel.fst`) with strings represented as finite UTF-16 code-unit sequences (`list int`) so the model relies on `Prims` alone, matches `.Length` and slicing semantics on .NET and JavaScript across BMP and supplementary characters, and uses zero `admit` or `assume` declarations.

Four theorems are proved over the model and anchored in `proofs.json` (`Proofs.Ladder`):

1. `identity-no-credential` (`identity_no_credential`): missing, malformed, unconfigured bearer, or unknown/mismatched session presentations always decide `Refused` and never yield `Admitted` or `Anonymous`.
2. `identity-revocation-wins` (`identity_revocation_wins`): any revoked session record never admits on any credential at any clock reading, decides `Refused(Revoked)` on its matching well-formed session identifier regardless of `ExpiresAt`, `LastUsedAt`, or `IdleLimit`, and stays revoked across subsequent `recordUse` calls.
3. `identity-expiry-monotone` (`identity_expiry_monotone`): any record decided `Refused(Expired)` at clock `t1` decides `Refused(Expired)` at every `t2 >= t1` before and after `recordUse`, and `recordUse` leaves `ExpiresAt` unchanged.
4. `identity-forms-disjoint` (`identity_forms_disjoint`): canonical subject formatting (`<issuer-utf16-length>:<issuer><id>`) and anonymous session formatting (`anon:<id>`) are each injective, their images are strictly disjoint and non-empty, and both round-trip through their parsers.

Extraction runs on the proof kit's Custard F# backend (`proofs/proofs-kit.json`, `leg: "custard"`), emitting `proofs/oracle/` (`Custard.fsproj`, `FStarCustard.fs`, `SessionModel.fs`) with no `--strict-indentation-` compiler flag so `global.json` stays on `rollForward: latestFeature`, and deriving `tests/Fuaran.Identity.Tests/Fable/FStarCustard.fs` so `Proofs.Oracle` runs the exact extracted oracle beside `Fuaran.Identity` on both .NET and Fable/Node.

## D12 — ASP.NET Core cookie session adapter: classified configuration, single-lookup request cache, cross-site checks, and opaque refusals

`Fuaran.Identity.AspNetCore` implements the web carriage layer (`D4`) for ASP.NET Core while referencing `Fuaran.Identity`, `FSharp.Core`, and the `Microsoft.AspNetCore.App` shared framework alone (`D5`):

1. **Classified fail-closed startup**: `AdapterConfig.classify` / `SessionAdapter.classifyConfig` maps `AdapterOptions` totally into `Configured`, `SessionsOnly` (no sign-in configured; every `PathAccess.RequireSignedIn` prefix fails closed), or `Invalid of string list` (accumulating all defects in one pass). Startup logs the classification to `ILogger` and raises `InvalidOperationException` naming every defect before the host binds a port.
2. **One lookup per request**: middleware in front of guarded path prefixes and downstream principal resolvers (`decide`, `resolvePrincipal`, `tryPrincipalString`, `trySubject`) share one `RequestSessionState` cached on `HttpContext.Items` under a private key, so a request checked by middleware and resolved again by an endpoint performs one `SessionStore.Find` and zero duplicate lookups.
3. **Hardened cookies, rotation, and revocation**: session identifiers draw 256 bits (`32` bytes) from `RandomNumberGenerator` encoded as 43 unpadded Base64url characters, carried in cookies with `HttpOnly = true`, `Secure = true`, `SameSite = Lax`, and `Path = "/"`. `signIn` issues a new identifier and removes the old record from `SessionStore` immediately; `signOut` marks the stored record `Revoked = true` and deletes the cookie.
4. **Cross-site checks without custom client-shim headers**: state-changing requests (`POST`, `PUT`, `PATCH`, `DELETE`, and any non-read method) refuse `Sec-Fetch-Site: cross-site` and mismatched or `null` `Origin` headers (`403`). Form posts (`application/x-www-form-urlencoded`, `multipart/form-data`) and `FormProtectedPaths` additionally require a per-session HMAC-SHA256 anti-forgery token compared in constant time via `CryptographicOperations.FixedTimeEquals`, while same-origin non-form event posts pass via `Sec-Fetch-Site` and `Origin` alone.
5. **Opaque refusal answers (`spec/SPECIFICATION.md` §7.5)**: refused requests answer `401` when the caller is unknown (`NonePresented`, `Malformed`, `Unknown`, `Revoked`, `Expired`, `Idle`, or unauthenticated `SessionsOnly` hits on `RequireSignedIn`) and `403` when known and not allowed (`Anonymous` on `RequireSignedIn`, `SessionsOnly` with a known session on `RequireSignedIn`, or cross-site/anti-forgery refusals), always with `Content-Length: 0` and zero body bytes so callers cannot probe whether a guessed session identifier exists. Structured reasons go exclusively to `ILogger`.

## D13 — Live-connection termination order, composite session-principal connection strings, active-use sweeps, and replacement notifications

Inbound events on a principal-bound live transport fail closed automatically when a session changes or expires, whereas outbound server pushes continue flowing down an open stream unless the session's connections are actively closed (`spec/SPECIFICATION.md` §7.6). `Fuaran.Identity.AspNetCore` closes that gap without taking any package dependency on transport or UI libraries (`D5`):

1. **Transport-blind `ConnectionRegister`**: `ConnectionRegister` maps each `SessionId` to its registered `unit -> unit` closer callbacks over an immutable map under a lock, returning an idempotent `IDisposable` for natural disconnects and snapshotting closers under the lock before invoking them outside the lock with per-closer exception isolation so re-entrant `Dispose()` or `CloseSession` calls never deadlock and one failing closer never leaves sibling connections open.
2. **Deterministic termination order**: on `signOut`, `handleSignOut`, `revokeSessionAsync`, and session replacement during `signIn`, the adapter updates `SessionStore` under the runtime store gate, closes every registered connection of the ended `SessionId` **first**, clears or rotates the session cookie **second**, and writes the HTTP response **third**. Because closing is keyed by `SessionId` rather than `Subject`, signing out or revoking one browser or device leaves every other device of the same user untouched.
3. **Sweeps and pre-push checks honouring `D10`**: `SessionAdapter.sweep` / `sweepAsync` evaluates each session currently holding an open connection by applying `SessionRecord.recordUse` (keeping `ExpiresAt` fixed) and running `Session.decide`: active sessions persist the updated `LastUsedAt` so passive viewers are not refused as `Idle`, while missing, replaced, revoked, or expired (`now >= ExpiresAt`) sessions have all registered connections closed immediately. `SessionAdapter.canPush` / `isSessionActive` performs the same check before an outbound server push and closes connections immediately if the session ended between sweeps.
4. **Disjoint composite connection-principal strings**: for transports whose `HttpContext -> string` principal resolver both signs the connection token and hands a single string to the host's connection factory, `SessionAdapter.resolveConnectionPrincipal` emits `s:<sid-len>:<session-id>|<principal-string>` (`""` when refused) and `SessionAdapter.trySplitConnectionPrincipal` splits it back into `(SessionId, principalString)`. The `"s:"` prefix keeps composite strings strictly disjoint from bare subject (`'1'..'9'`) and anonymous (`"anon:"`) strings while preserving the core principal string byte for byte.
5. **Verified replacement notice (`AQ11`)**: `AdapterOptions.OnSessionReplaced` receives `{ EndedSessionId; StartedSessionId }` during `signIn` only when the prior cookie resolved to an active stored session (never on forged, unknown, revoked, expired, or idle cookies) and passes zero application state between sessions.
