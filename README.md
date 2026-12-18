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
  - `spec/SPECIFICATION.md` specifies the terms, string forms, check order, decision table, and corpus schema.
  - `corpus/decisions.json` and `corpus/string-forms.json` pin every refusal, boundary condition, and string-form non-collision pair across both .NET and Fable/Node.

## Dependencies

`Fuaran.Identity` depends on `FSharp.Core` alone and ships its F# sources under `fable/` in the NuGet package for Fable compilation.

## Verification

Requirements: PowerShell 7+, .NET SDK `10.0.203` (pinned in `global.json`), and Node 22+.

```powershell
pwsh ./run.ps1
```

## Licence

Apache-2.0. See `LICENSE` and `NOTICE`.
