# The proof leg

The pure session decision kernel and canonical principal string forms of `Fuaran.Identity` (`src/Fuaran.Identity/Subject.fs`
and `src/Fuaran.Identity/Session.fs`) are modelled and proved in F\* (`SessionModel.fst`), extracted to F# via F\*'s Custard
backend (`oracle/`), and held against the shipped library on both .NET and Fable/Node. What is proved, what is tested, what is
assumed, and what is policy is declared in [`../proofs.json`](../proofs.json) and checked against the repository tree by the
`Proofs.Ladder` test family.

## How the leg runs

`pwsh ./proofs/check.ps1` runs the proof leg directly, and `pwsh ./run.ps1` runs it as stage 7 (`proofs`). `proofs-kit.json`
pins one release asset of the Fuaran.Core proof kit by SHA-256 on its `custard` leg. `check.ps1` verifies the kit archive
against its pinned digest, unpacks it into the gitignored `.kit/`, installs or locates the pinned prover (F\* `v2026.10.11` with
bundled Z3 `4.13.3`) under the gitignored `.fstar/`, and executes four steps:

1. **Check**: verifies `SessionModel.fst` from a cold module cache under `--z3rlimit 40 --quake 3 --report_assumes error` and
   records its wall-clock time against `modules.json`. `-Runs 3` (`run.ps1 -ProofRuns 3`) repeats the cold check three times;
   `-Strict` fails on any incomplete budget declaration.
2. **Extract and guard**: extracts `SessionModel.fst` in one Custard pass (`--codegen FSharp --custard_split`), diffs
   `oracle/SessionModel.fs`, `oracle/FStarCustard.fs`, and `oracle/Custard.fsproj` byte for byte against the committed oracle,
   builds `oracle/Custard.fsproj` as generated (with no `--strict-indentation-` compiler flag and no SDK roll-forward
   exception), and runs the oracle-independence guard so the oracle can never reach production code.
3. **Fable oracle**: derives and byte-holds `../tests/Fuaran.Identity.Tests/Fable/FStarCustard.fs`, builds and transpiles
   `Fuaran.Identity.Tests.Fable.fsproj` with Fable, and runs its standalone oracle checks under Node.
4. **Host families**: runs `Proofs.Oracle` (the differential comparing `SessionModel` and `Fuaran.Identity` over
   `corpus/decisions.json`, `corpus/string-forms.json`, 64-bit extremes, seeded lifecycles, and perturbed-decision failure
   probes) and `Proofs.Ladder` (`proofs.json` held to the tree with go-red mutation cases). `Proofs.Oracle` also runs under
   Fable/Node in `run.ps1`'s `fable` stage via `tests/Fuaran.Identity.Tests/Node/`.

## What is proved

- **`identity-no-credential`** (`identity_no_credential`): `CNone`, `CMalformed`, `CBearer`, or a `CSession` presentation with
  an invalid identifier, missing stored record, or mismatched stored record identifier always decides `DRefused` and never
  yields `DAdmitted` or `DAnonymous`.
- **`identity-revocation-wins`** (`identity_revocation_wins`): any record with `sr_revoked = true` is refused on every
  credential at every clock reading, decides `DRefused RRevoked` on its matching valid session identifier regardless of
  `sr_expires_at`, `sr_last_used_at`, or `sr_idle_limit`, and stays revoked across `record_use`.
- **`identity-expiry-monotone`** (`identity_expiry_monotone`): any record decided `DRefused RExpired` at clock `t1` decides
  `DRefused RExpired` at every `t2 >= t1` before and after `record_use`, any record at or past `sr_expires_at` never admits at
  any `t2 >= t1`, and `record_use` leaves `sr_expires_at` unchanged.
- **`identity-forms-disjoint`** (`identity_forms_disjoint`): canonical subject formatting (`<issuer-utf16-length>:<issuer><id>`)
  and canonical anonymous formatting (`anon:<id>`) are each injective, their images are strictly disjoint and non-empty, and
  every valid principal form round-trips through `try_parse_subject`, `try_parse_anonymous`, and `try_parse_principal`.

## Without the prover

`pwsh ./run.ps1 -SkipProofs` runs stages 1 through 6 and reports `proofs` as `SKIPPED` by name. CI runs `./run.ps1 -SkipProofs`
on Linux and Windows in its `gate` matrix and runs `./proofs/check.ps1 -Runs 3 -Strict` in a dedicated `proofs` job on Linux.

## Updating the model

Edit `SessionModel.fst`, run `pwsh ./proofs/check.ps1 -Extract` to regenerate `oracle/` and
`tests/Fuaran.Identity.Tests/Fable/FStarCustard.fs`, update `../proofs.json` if top-level lemmas changed, and commit the
updated model and extracted files together.
