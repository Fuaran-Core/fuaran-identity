# Stability

The version record of `Fuaran.Identity`. Every package in this repository ships at the single `<Version>` declared in `Directory.Build.props`. Newest first.

## How a change moves the version

The public surface is every public type, record field, union case, and module function in `Fuaran.Identity`, together with the canonical string forms and decision rules in `spec/SPECIFICATION.md`.

- **A new case on a closed union** (`Credential`, `SessionMethod`, `Refusal`, `Decision`, `PrincipalForm`) breaks exhaustive pattern matches, and **a new field on a public record** (`Subject`, `SessionRecord`, `StoreWitness`, `IdentityStore`) breaks record construction. Both are breaking changes and advance the minor version while on `0.x`.
- **A change to a canonical string form or decision verdict** for any already-specified input in `spec/SPECIFICATION.md` or `corpus/` is breaking and is recorded in `DECISIONS.md`.
- **A new function or module beside existing ones** is additive.
- **A defect fix** bringing code into agreement with `spec/SPECIFICATION.md` without altering public signatures moves the patch version.

An untagged draft slot carries additive work without advancing its version number.

## 0.1.0

A draft: not yet tagged or published. First cut of `Fuaran.Identity`:

- **Identifiers and string forms**: `SessionId`, `Subject`, `PrincipalForm`, injective `<issuer-utf16-length>:<issuer><id>` subject formatting/parsing, and disjoint `anon:<session-id>` anonymous formatting/parsing.
- **Session model and total decision**: `Credential` (`None`, `Session`, `Bearer`, `Malformed`) and raw presentation parsers (`Credential.parseSession`, `Credential.parseBearer`), `SessionMethod`, `SessionRecord`, the six closed `Refusal` cases (`NonePresented`, `Malformed`, `Unknown`, `Revoked`, `Expired`, `Idle`), `Decision` (`Admitted`, `Anonymous`, `Refused`), and `Session.decide` with explicit `int64` clock injection.
- **Pure record acts**: `SessionRecord.issue`, `SessionRecord.issueAnonymous`, `SessionRecord.recordUse`, `SessionRecord.replace`, and `SessionRecord.revoke`.
- **Store witness seam**: `FlowId`, `StoreWitness<'id, 'record>`, `SessionStore`, `FlowStore<'state>`, `IdentityStore<'flow>`, `SessionStore` helpers, and `MemoryStore` (`create`, `createSessions`, `createFlows`, `createIdentity`).
- **Specification and conformance corpus**: `spec/SPECIFICATION.md`, `corpus/decisions.json`, and `corpus/string-forms.json`, verified on .NET and under Fable on Node.
- **Formal session proof model and claims ladder**: `proofs/SessionModel.fst` proving `identity-no-credential`, `identity-revocation-wins`, `identity-expiry-monotone`, and `identity-forms-disjoint`; Custard-extracted F# oracle (`proofs/oracle/`) built without `--strict-indentation-` or SDK roll-forward exception; cross-host differential (`identity-differential` / `Proofs.Oracle`) on .NET and Fable/Node; and `proofs.json` held to the tree by `Proofs.Ladder`.

Dependencies: `FSharp.Core` `10.1.300` alone; Fable-clean (`fable/` sources packed).
