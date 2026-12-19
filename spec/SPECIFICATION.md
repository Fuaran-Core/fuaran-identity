# Fuaran.Identity Specification

This specification defines the portable data model, canonical string forms, total session decision table, record acts, store witness seam, verdict corpus format, and framework-neutral web carriage adapter contract of `Fuaran.Identity`. Any conforming host implementation in any language MUST produce identical string forms and identical verdicts over every vector in `corpus/`, and any conforming web framework adapter MUST satisfy Section 7.

---

## 1. Terms

| Term | Definition |
|---|---|
| **Clock reading (`now`)** | A 64-bit signed integer (`int64`) supplied explicitly by the caller on an ordered monotonic or epoch timeline chosen by the host (for example milliseconds since the Unix epoch). The core never reads a system clock. |
| **Session identifier (`SessionId`)** | An opaque server-minted token of 1 to 256 RFC 3986 unreserved ASCII characters (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`). The core draws no randomness; identifiers are passed in by the host. |
| **Flow identifier (`FlowId`)** | An opaque identifier for a sign-in flow's pending state, governed by the same 1 to 256 RFC 3986 unreserved ASCII grammar as `SessionId`. |
| **Subject (`Subject`)** | An authenticated party consisting of a non-empty `Issuer` string (the authority vouching for the party) and a non-empty `Id` string (the identifier within that issuer). |
| **Credential (`Credential`)** | What a connection presented: `None` (nothing presented), `Session` (a `SessionId`), `Bearer` (a visible US-ASCII token string `0x21..0x7E` of length 1..4096, declared in the core model now and evaluated in a later stage), or `Malformed` (a syntactically invalid presentation). |
| **Session method (`SessionMethod`)** | How a session was established: `Anonymous`, `Oidc`, `Link`, `Passkey`, or `Custom(name)`. Passwords do not exist in the model. |
| **Session record (`SessionRecord`)** | Server-held record for one session: `Id`, `Subject` (`Subject` or none), `Method`, `IssuedAt`, `ExpiresAt`, `LastUsedAt`, `IdleLimit`, `Revoked`, and `Replaced` (`SessionId` or none). |
| **Refusal (`Refusal`)** | Closed enumeration of six refusal reasons: `NonePresented`, `Malformed`, `Unknown`, `Revoked`, `Expired`, `Idle`. |
| **Decision (`Decision`)** | Closed outcome of `Session.decide`: `Admitted(Subject)`, `Anonymous(SessionId)`, or `Refused(Refusal)`. |
| **Store witness (`StoreWitness`)** | A record of three asynchronous operations (`Find`, `Put`, `Remove`) keyed by identifier, instantiated for `SessionRecord` (`SessionStore`) and pending flow state (`FlowStore<'State>`). |

---

## 2. Canonical String Forms

Downstream runtimes and transports frequently accept a single principal string. `Fuaran.Identity` defines two canonical string forms whose images are strictly disjoint and round-trip losslessly.

### 2.1 Subject String Form

For a valid `Subject` with non-empty `Issuer` and non-empty `Id`:

```text
<issuer-utf16-length>:<issuer><id>
```

1. `<issuer-utf16-length>` is the number of UTF-16 code units in `Issuer`, rendered in base-10 ASCII digits with **no leading zero** and no sign (`[1-9][0-9]*`).
   - Host note: in .NET and JavaScript, string `.Length` counts UTF-16 code units directly. A host whose native strings index UTF-8 bytes (such as Go or Rust) or Unicode scalar values (such as Python) MUST count UTF-16 code units (1 for BMP scalar values `U+0000..U+FFFF`, 2 for supplementary scalar values `U+10000..U+10FFFF`) when formatting and slicing `<issuer>`.
2. `:` is a single ASCII colon (`U+003A`).
3. `<issuer>` is the exact `Issuer` text, and `<id>` is the exact `Id` text immediately following `<issuer>` with no separator between them.

**Parsing (`Subject.tryParse`)**:
- Input MUST have at least 4 UTF-16 code units and start with an ASCII digit `'1'..'9'`.
- Read all consecutive ASCII digits `'0'..'9'` up to the first `':'`, rejecting any value greater than the input length.
- Let `n` be that positive integer (`n >= 1`) and `c` be the zero-based index of `':'`.
- Require `c + 1 + n < totalLength` so that `<id>` has length at least 1.
- Extract `Issuer = text[c + 1 .. c + n]` and `Id = text[c + 1 + n .. totalLength - 1]`.

**Injectivity**:
If `format(s1) = format(s2)`, both strings begin with canonical decimal digits terminated by the first `':'`, uniquely fixing `n1 = n2 = n`. The next `n` code units fix `s1.Issuer = s2.Issuer`, and the remaining suffix fixes `s1.Id = s2.Id`.

### 2.2 Anonymous Session String Form

For a well-formed `SessionId(id)`:

```text
anon:<id>
```

**Parsing (`SessionId.tryParseAnonymous`)**:
- Input MUST start with the five ASCII characters `"anon:"`.
- The suffix `<id>` after `"anon:"` MUST satisfy `SessionId.isValid` (1..256 characters in `[A-Za-z0-9._~-]`).

### 2.3 Disjointness and Empty-Refusal Separation

1. Every formatted `Subject` starts with an ASCII digit (`'0'..'9'`; `'1'..'9'` for every valid `Subject`).
2. Every formatted anonymous session starts with `'a'` (`"anon:"`).
3. Therefore, **no `Subject` string form can ever equal any anonymous session string form**, even when `Issuer` is `"anon"` or `Id` begins with `":..."`.
4. Neither string form is ever the empty string `""`, which `Decision.principalStringOrEmpty` reserves for `Decision.Refused`.

---

## 3. Session Decision: Order of Checks and Decision Table

`Session.decide(now, credential, record)` is a total, pure function taking a clock reading `now: int64`, a `credential: Credential`, and a looked-up `record: SessionRecord option`.

### 3.1 Strict Check Order

Checks execute in the exact sequence below; the first matching rule determines the `Decision`:

1. **No credential presented**: `credential` is `Credential.None` -> `Refused(NonePresented)`.
2. **Malformed presentation**:
   - `credential` is `Credential.Malformed`, OR
   - `credential` is `Credential.Bearer(token)` and `token` is outside `1..4096` visible US-ASCII (`0x21..0x7E`), OR
   - `credential` is `Credential.Session(id)` and `id` fails `SessionId.isValid` (`1..256` characters in `[A-Za-z0-9._~-]`)
   -> `Refused(Malformed)`.
3. **Bearer token (reserved for later stage)**: `credential` is `Credential.Bearer(token)` (well-formed) -> `Refused(Unknown)`.
4. **Unknown session**: `record` is `None`, or `record` is `Some(r)` with `r.Id <> id` -> `Refused(Unknown)`.
5. **Revoked (precedes expiry and idle)**: `r.Revoked = true` -> `Refused(Revoked)`.
6. **Absolute expiry (precedes idle)**: `now >= r.ExpiresAt` -> `Refused(Expired)`.
7. **Idle limit**: `r.IdleLimit <= 0` or `now >= r.LastUsedAt + r.IdleLimit` (evaluated in exact mathematical integer arithmetic without 64-bit wraparound) -> `Refused(Idle)`.
8. **Admission**:
   - `r.Subject` is `None` -> `Anonymous(r.Id)`.
   - `r.Subject` is `Some(subject)` with `Subject.isValid(subject)` -> `Admitted(subject)`.
   - `r.Subject` is `Some(subject)` failing `Subject.isValid(subject)` -> `Refused(Malformed)`.

### 3.2 Decision Table

| Step | `credential` | `record` | `r.Revoked` | `now >= r.ExpiresAt` | `r.IdleLimit <= 0` or `now >= r.LastUsedAt + r.IdleLimit` | `r.Subject` | Verdict |
|---|---|---|---|---|---|---|---|
| 1 | `None` | any | any | any | any | any | `Refused(NonePresented)` |
| 2 | `Malformed` or invalid token syntax | any | any | any | any | any | `Refused(Malformed)` |
| 3 | `Bearer(valid)` | any | any | any | any | any | `Refused(Unknown)` |
| 4a | `Session(id)` (valid) | `None` | — | — | — | — | `Refused(Unknown)` |
| 4b | `Session(id)` (valid) | `Some(r)` where `r.Id <> id` | any | any | any | any | `Refused(Unknown)` |
| 5 | `Session(id)` (valid) | `Some(r)` where `r.Id = id` | `true` | any | any | any | `Refused(Revoked)` |
| 6 | `Session(id)` (valid) | `Some(r)` where `r.Id = id` | `false` | `true` | any | any | `Refused(Expired)` |
| 7 | `Session(id)` (valid) | `Some(r)` where `r.Id = id` | `false` | `false` | `true` | any | `Refused(Idle)` |
| 8a | `Session(id)` (valid) | `Some(r)` where `r.Id = id` | `false` | `false` | `false` | `None` | `Anonymous(r.Id)` |
| 8b | `Session(id)` (valid) | `Some(r)` where `r.Id = id` | `false` | `false` | `false` | `Some(valid s)` | `Admitted(s)` |
| 8c | `Session(id)` (valid) | `Some(r)` where `r.Id = id` | `false` | `false` | `false` | `Some(invalid s)` | `Refused(Malformed)` |

### 3.3 Boundary Rules and Monotonicity

- **Half-open validity windows**:
  - Absolute window: valid while `now < ExpiresAt`; refused as `Expired` at `now = ExpiresAt` and every `now > ExpiresAt`.
  - Idle window: when `IdleLimit > 0`, valid while `now < LastUsedAt + IdleLimit`; refused as `Idle` at `now = LastUsedAt + IdleLimit` and every `now > LastUsedAt + IdleLimit`.
- **Revocation wins**: an unrevoked-to-revoked transition is checked at Step 5 before `ExpiresAt` (Step 6) and `IdleLimit` (Step 7), so a revoked record answers `Refused(Revoked)` at every clock reading.
- **Expiry monotonicity and live-connection use**: an open live connection counts as use of a session (`SessionRecord.recordUse`), advancing `LastUsedAt` so an active viewer is not refused as `Idle`, while `ExpiresAt` never moves; once `now >= ExpiresAt`, every subsequent clock reading refuses the session.

---

## 4. Record Acts

All four acts over `SessionRecord` are pure total functions with clock readings and identifiers supplied by the caller:

1. **`issue(id, subject, method, expiresAt, idleLimit, now)`**:
   Produces `{ Id = id; Subject = subject; Method = method; IssuedAt = now; ExpiresAt = expiresAt; LastUsedAt = now; IdleLimit = idleLimit; Revoked = false; Replaced = None }`.
2. **`recordUse(now, record)`**:
   Produces `{ record with LastUsedAt = now }`. Every other field (`Id`, `Subject`, `Method`, `IssuedAt`, `ExpiresAt`, `IdleLimit`, `Revoked`, `Replaced`) is unchanged.
3. **`replace(newId, subject, method, expiresAt, idleLimit, now, previous)`**:
   Produces `{ Id = newId; Subject = subject; Method = method; IssuedAt = now; ExpiresAt = expiresAt; LastUsedAt = now; IdleLimit = idleLimit; Revoked = false; Replaced = Some previous.Id }`.
4. **`revoke(now, record)`**:
   Produces `{ record with Revoked = true }`.

---

## 5. Store Seam

`StoreWitness<'Id, 'Record>` is a witness record of three operations:

- `Find : 'Id -> Async<'Record option>`
- `Put : 'Id -> 'Record -> Async<unit>`
- `Remove : 'Id -> Async<unit>`

`SessionStore` instantiates `StoreWitness<SessionId, SessionRecord>`, and `FlowStore<'State>` instantiates `StoreWitness<FlowId, 'State>` so pending sign-in flow state shares the exact same witness shape. `IdentityStore<'Flow>` pairs `{ Sessions: SessionStore; Flows: FlowStore<'Flow> }`. The seam prescribes no storage layout or persistence engine.

---

## 6. Conformance Corpus (`corpus/`)

The conformance corpus consists of two UTF-8 JSON files:

1. `corpus/decisions.json`:
   - Root object `{ "schema": "fuaran-identity-decisions-v1", "vectors": [ ... ] }`.
   - Each vector holds `id` (string), `description` (string), `now` (64-bit signed integer), `credential` (`{"kind": "none"}` | `{"kind": "malformed"}` | `{"kind": "session", "id": "<string>"}` | `{"kind": "bearer", "token": "<string>"}`), `record` (`null` or a `SessionRecord` object), and `expected`:
     - `{"kind": "admitted", "subject": {"issuer": "...", "id": "..."}, "principalForm": "..."}`
     - `{"kind": "anonymous", "session": "...", "principalForm": "..."}`
     - `{"kind": "refused", "reason": "none_presented" | "malformed" | "unknown" | "revoked" | "expired" | "idle", "principalForm": ""}`
2. `corpus/string-forms.json`:
   - Root object `{ "schema": "fuaran-identity-string-forms-v1", "roundTrip": [ ... ], "distinctPairs": [ ... ], "invalid": [ ... ], "presentations": [ ... ] }`.
   - `roundTrip`: canonical subject and anonymous forms that MUST format to `formatted` and parse back to the exact input value via both specific and unified (`PrincipalForm`) parsers.
   - `distinctPairs`: pairs of distinct principals (`subject` vs `subject`, `subject` vs `anonymous`, `anonymous` vs `anonymous`) whose formatted strings MUST NOT be equal.
   - `invalid`: strings that MUST be rejected (`None`) by `Subject.tryParse`, `SessionId.tryParseAnonymous`, and `PrincipalForm.tryParse`.
   - `presentations`: optional raw session/bearer string values (`null` or string) mapped through `Credential.parseSession` / `Credential.parseBearer` and evaluated by `Session.decide`.

---

## 7. Web Carriage Adapter Contract

The core kernel owns no HTTP request, cookie, header, or status code. Each web framework carriage adapter (such as `Fuaran.Identity.AspNetCore`, or a counterpart for another HTTP framework) MUST satisfy the following rules so that security properties and caller-visible answers remain uniform across frameworks.

### 7.1 Session Identifiers and Cookie Attributes

1. **Cryptographic entropy**: whenever an adapter issues a new session identifier (for an anonymous visitor session or at sign-in), it MUST draw at least 256 bits (`32` bytes) from the platform's cryptographically secure random number generator and encode the bytes into a well-formed `SessionId` token (`1..256` RFC 3986 unreserved ASCII characters `[A-Za-z0-9._~-]`, such as 43 unpadded Base64url characters).
2. **Required cookie attributes**: every `Set-Cookie` header that issues, rotates, or clears the session cookie MUST carry all four attributes:
   - `HttpOnly` (inaccessible to client-side scripts)
   - `Secure` (transmitted over HTTPS only, with `localhost` accepted by RFC 6265bis user agents during local development)
   - `SameSite=Lax`
   - `Path=/`

### 7.2 Classified Configuration and Fail-Closed Startup

An adapter MUST classify host configuration through a total function into one of three states:

1. **`Configured`**: session storage, positive `IdleLimit` and `AbsoluteLimit` (`0 < IdleLimit <= AbsoluteLimit`), a valid RFC 6265 cookie name, valid path prefixes, and sign-in capability are all declared.
2. **`SessionsOnly`**: session parameters are valid and no sign-in capability is declared. Every path marked as requiring a signed-in subject MUST fail closed.
3. **`Invalid(defects)`**: one or more configuration defects are present (for example `IdleLimit <= 0`, `AbsoluteLimit <= 0`, `IdleLimit > AbsoluteLimit`, an empty or invalid cookie name, guarded paths or sign-in declared without a `SessionStore`, malformed path prefixes or allowed origins, or a partially declared sign-in configuration).

At startup, the adapter MUST write its classification (`Configured`, `SessionsOnly`, or `Invalid`) to the host's structured log, and on `Invalid(defects)` MUST stop startup naming every defect before the host binds a listening port.

### 7.3 Single Per-Request Decision, Sign-In Replacement, and Sign-Out Revocation

1. **One lookup per request**: evaluating a request's session MUST read the session cookie, parse it via `Credential.parseSession`, call `SessionStore.Find` at most once for that HTTP request, run `Session.decide` at the host's clock reading, persist `SessionRecord.recordUse` when admitted or anonymous, and cache the resulting `Decision` on the request context. Subsequent reads on the same HTTP request MUST return the cached decision with zero store lookups.
2. **Sign-in rotation**: signing a `Subject` in MUST mint a fresh cryptographic `SessionId`, remove any prior session record from the store so the previous `SessionId` is dead from that response onward, persist the new `SessionRecord` (recording `Replaced = Some previous.Id` when replacing an active prior session), close every registered live connection of the ended `SessionId` BEFORE rotating the session cookie and BEFORE writing the response (Section 7.6), update the request cache, and notify the host's optional replacement callback when an active prior session was replaced.
3. **Sign-out revocation**: signing out MUST mark the stored `SessionRecord` revoked (`SessionRecord.revoke`), close every registered live connection of that `SessionId` BEFORE clearing the session cookie with the required attributes of Section 7.1 and BEFORE writing the response (Section 7.6), and clear cached admission on the request context.

### 7.4 Cross-Site Request Checks

On every state-changing HTTP request (any method other than `GET`, `HEAD`, `OPTIONS`, or `TRACE`, including `POST`, `PUT`, `PATCH`, and `DELETE`):

1. If a `Sec-Fetch-Site` header is present with value `cross-site` (case-insensitive), the adapter MUST refuse the request (`403`).
2. If an `Origin` header is present and does not match the request's normalized `scheme://host[:port]` origin (or an explicitly configured allowed origin), or is `null`, the adapter MUST refuse the request (`403`).
3. When the request carries an HTML form content type (`application/x-www-form-urlencoded` or `multipart/form-data`) or targets a form-protected endpoint (such as sign-out), it MUST carry a cryptographic per-session anti-forgery token in a form field, and the adapter MUST verify that field in constant time against the active session's expected token before admitting the request (`403` on missing, malformed, or mismatched tokens). Same-origin non-form requests (such as JSON event posts) pass via the `Sec-Fetch-Site` and `Origin` checks without requiring a form body.

### 7.5 Status Codes and Opaque Refusal Answers

A refused request MUST short-circuit before reaching downstream handlers and answer with one of two HTTP status codes and a completely empty payload:

| Condition | HTTP Status | Response Body & Headers | Server Diagnostic Log |
|---|---|---|---|
| Caller is not known: no cookie (`NonePresented`), syntactically invalid cookie (`Malformed`), unknown or replaced session (`Unknown`), revoked session (`Revoked`), expired session (`Expired`), idle session (`Idle`), or unauthenticated hit on a signed-in-only path under `SessionsOnly` | `401 Unauthorized` | **Empty (`Content-Length: 0`)** — zero bytes, no refusal reason, no echoed session identifier | Records status code, request method/path, and structured refusal reason |
| Caller or request is known and not allowed: an `Anonymous` session requesting a signed-in-only path, a signed-in-only path closed under `SessionsOnly` with a known session, or any cross-site (`Sec-Fetch-Site`, `Origin`) or form anti-forgery refusal | `403 Forbidden` | **Empty (`Content-Length: 0`)** — zero bytes, no refusal reason, no echoed session identifier | Records status code, request method/path, and structured refusal reason |

Revealing whether a refused credential failed as `Unknown`, `Revoked`, `Expired`, or `Idle` would allow an unauthenticated caller to probe whether a guessed session identifier exists in the store. Conforming adapters MUST keep refusal reasons exclusively in server-side logs and emit zero diagnostic text or identifier fragments in HTTP refusal responses.

### 7.6 Live-Connection Lifecycle, Termination Order, and Session Replacement

Inbound events on a live connection fail closed once a session changes or expires, whereas outbound server pushes continue reaching an already-open stream unless the connection itself is closed when its session ends. Every conforming adapter MUST provide transport-agnostic live-connection lifecycle management satisfying these five rules:

1. **Transport-agnostic connection register**:
   - A host records an open connection under its `SessionId` together with a plain closer function (`unit -> unit`) and receives a disposable registration handle that removes the entry when the connection closes for its own reasons.
   - The register MUST reference zero transport types, MUST be safe under concurrent calls from multiple threads, MUST isolate exceptions thrown by individual closers so one failing closer never prevents remaining connections of that session from closing, and MUST invoke closers outside internal locks so re-entrant disposal never deadlocks.
2. **Mandatory termination order on session end**:
   - Whenever a session ends during an HTTP request—by sign-out, explicit session revocation, or replacement at sign-in—the adapter MUST execute these actions in this exact order every time:
     1. **Close every registered connection of the ended `SessionId` FIRST**.
     2. **Clear or rotate the session cookie SECOND** (with the required attributes of Section 7.1, updating request-scoped cached state).
     3. **Write the HTTP response THIRD**.
   - Closing connections is keyed strictly by `SessionId`: ending one session of an authenticated `Subject` MUST leave every other `SessionId` (such as a second browser or second device of the same `Subject`) and its open connections untouched.
3. **Time-limit sweeps, open-connection use, and pre-push checks**:
   - **Active connection counts as use**: when a host runs a sweep at clock reading `now`, every `SessionId` currently holding at least one open connection in the register is looked up in `SessionStore`. If its record is present, unrevoked, and strictly before `ExpiresAt` (`now < ExpiresAt`, with positive `IdleLimit` and well-formed principal), the sweep MUST record active use (`SessionRecord.recordUse(now, record)`), advancing `LastUsedAt` without altering `ExpiresAt` so an engaged viewer is not refused as `Idle` while `ExpiresAt` still ends the session.
   - **Sweep termination**: if the stored record is absent (unknown or replaced), marked `Revoked = true`, or at/past its absolute limit (`now >= ExpiresAt`), the sweep MUST close all connections registered under that `SessionId` and MUST NOT record use.
   - **Pre-push check**: before pushing an outbound frame between sweeps, a host MAY check at clock reading `now` whether a connection's `SessionId` still stands; when the session no longer stands, the adapter MUST immediately close that session's registered connections and return `false` so nothing is pushed between a limit or revocation and the next sweep.
4. **Composite session-and-principal connection string**:
   - For transports that resolve one principal string from the HTTP request, bind connection tokens to it, and hand that single string to the host's connection factory, the adapter provides an injective composite connection-principal format:

     ```text
     s:<session-id-length>:<session-id>|<principal-string>
     ```

   - `<session-id-length>` is the positive canonical base-10 length (no leading zero, `1..256`) of `<session-id>`, `<session-id>` is a well-formed `SessionId` token, `|` separates the session prefix from `<principal-string>`, and `<principal-string>` is byte-for-byte identical to the canonical core principal string form of Section 2 (`<issuer-utf16-length>:<issuer><id>` or `anon:<id>`). Refused requests project to `""`.
   - Because it begins with `"s:"`, the composite form is strictly disjoint from bare `Subject` strings (`'1'..'9'`), bare anonymous session strings (`"anon:"`), and `""`. Splitting a valid composite string recovers `(SessionId, principalString)` losslessly so the host registers the connection under `SessionId` and passes `principalString` unchanged into its application runtime.
5. **Session replacement notice**:
   - When sign-in replaces a verified active prior session (anonymous or signed-in) on the same client, the adapter invokes the host's optional replacement callback with `{ EndedSessionId; StartedSessionId }`, transferring zero application state between the two sessions. Forged, unknown, revoked, expired, or idle cookies MUST NOT trigger the replacement callback.
