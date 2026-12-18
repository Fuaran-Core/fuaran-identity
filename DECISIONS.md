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
