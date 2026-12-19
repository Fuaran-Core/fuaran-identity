# Stability

The version record of `Fuaran.Identity`. Every package in this repository ships at the single `<Version>` declared in `Directory.Build.props`. Newest first.

## How a change moves the version

The public surface is every public type, record field, union case, and module function in `Fuaran.Identity` and `Fuaran.Identity.AspNetCore`, together with the canonical string forms, decision rules, and web carriage adapter contract in `spec/SPECIFICATION.md`.

- **A new case on a closed union** (`Credential`, `SessionMethod`, `Refusal`, `Decision`, `PrincipalForm`, `PathAccess`, `ConfigClassification`) breaks exhaustive pattern matches, and **a new field on a public record** (`Subject`, `SessionRecord`, `StoreWitness`, `IdentityStore`, `PathRule`, `SignInOptions`, `AdapterOptions`) breaks record construction. Both are breaking changes and advance the minor version while on `0.x`.
- **A change to a canonical string form or decision verdict** for any already-specified input in `spec/SPECIFICATION.md` or `corpus/` is breaking and is recorded in `DECISIONS.md`.
- **A new function or module beside existing ones** is additive.
- **A defect fix** bringing code into agreement with `spec/SPECIFICATION.md` without altering public signatures moves the patch version.

An untagged draft slot carries additive work without advancing its version number.

## 0.1.0

A draft: not yet tagged or published. First cut of `Fuaran.Identity` and `Fuaran.Identity.AspNetCore`:

- **Identifiers and string forms**: `SessionId`, `Subject`, `PrincipalForm`, injective `<issuer-utf16-length>:<issuer><id>` subject formatting/parsing, and disjoint `anon:<session-id>` anonymous formatting/parsing.
- **Session model and total decision**: `Credential` (`None`, `Session`, `Bearer`, `Malformed`) and raw presentation parsers (`Credential.parseSession`, `Credential.parseBearer`), `SessionMethod`, `SessionRecord`, the six closed `Refusal` cases (`NonePresented`, `Malformed`, `Unknown`, `Revoked`, `Expired`, `Idle`), `Decision` (`Admitted`, `Anonymous`, `Refused`), and `Session.decide` with explicit `int64` clock injection.
- **Pure record acts**: `SessionRecord.issue`, `SessionRecord.issueAnonymous`, `SessionRecord.recordUse`, `SessionRecord.replace`, and `SessionRecord.revoke`.
- **Store witness seam**: `FlowId`, `StoreWitness<'id, 'record>`, `SessionStore`, `FlowStore<'state>`, `IdentityStore<'flow>`, `SessionStore` helpers, and `MemoryStore` (`create`, `createSessions`, `createFlows`, `createIdentity`).
- **Specification and conformance corpus**: `spec/SPECIFICATION.md`, `corpus/decisions.json`, and `corpus/string-forms.json`, verified on .NET and under Fable on Node.
- **Formal session proof model and claims ladder**: `proofs/SessionModel.fst` proving `identity-no-credential`, `identity-revocation-wins`, `identity-expiry-monotone`, and `identity-forms-disjoint`; Custard-extracted F# oracle (`proofs/oracle/`) built without `--strict-indentation-` or SDK roll-forward exception; cross-host differential (`identity-differential` / `Proofs.Oracle`) on .NET and Fable/Node; and `proofs.json` held to the tree by `Proofs.Ladder`.
- **ASP.NET Core cookie session adapter (`Fuaran.Identity.AspNetCore`)**: classified fail-closed configuration (`AdapterOptions`, `PathAccess`, `PathRule`, `SignInOptions`, `SessionReplacement`, `ConfigClassification`, `AdapterConfig`, `SessionAdapter.classifyConfig` halting startup before port bind on defects), single-lookup `HttpContext.Items` decision caching (`decide`, `decideAsync`), 256-bit `RandomNumberGenerator` session identifiers and hardened cookies (`HttpOnly`, `Secure`, `SameSite=Lax`, `Path=/`), anonymous visitor session issuance, `signIn` rotation (removing the replaced record immediately and notifying `OnSessionReplaced` on active session replacement) and `signOut` / `handleSignOut` / `revokeSessionAsync` / `revokeSessionByIdAsync` revocation, transport-blind live-connection lifecycle (`ConnectionRegister`, deterministic `close connections -> clear/rotate cookie -> write response` termination order, `sweep` / `sweepAsync` active-use sweeps up to `ExpiresAt`, `canPush` / `isSessionActive` pre-push checks, and `formatConnectionPrincipal` / `resolveConnectionPrincipal` / `tryConnectionPrincipal` / `trySplitConnectionPrincipal`), segment-boundary path middleware (`AddFuaranIdentitySessions`, `UseFuaranIdentitySessions`), cross-site (`Sec-Fetch-Site`, `Origin`) and constant-time form anti-forgery checks (`antiForgeryToken`, `verifyCsrfTokenConstantTime`), opaque zero-byte `401`/`403` refusals logged to `ILogger`, and host seam projections (`resolvePrincipal`, `tryPrincipalString`, `tryPrincipalForm`, `trySubject`).

Dependencies:
- `Fuaran.Identity`: `FSharp.Core` `10.1.300` alone; Fable-clean (`fable/` sources packed).
- `Fuaran.Identity.AspNetCore`: `Fuaran.Identity` `0.1.0`, `FSharp.Core` `10.1.300`, and `Microsoft.AspNetCore.App` shared framework alone (.NET 10 only; no `fable/` sources packed).
