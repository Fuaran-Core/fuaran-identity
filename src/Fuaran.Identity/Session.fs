// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

namespace Fuaran.Identity

/// What a connection presented to identify itself.
[<RequireQualifiedAccess>]
type Credential =
    /// Nothing was presented (for example no cookie and no authorization header).
    | None
    /// A well-formed opaque session identifier.
    | Session of id: SessionId
    /// A bearer token presentation, declared in the core union now and evaluated in a later stage.
    | Bearer of token: string
    /// A credential presentation was present, and its syntax was malformed.
    | Malformed

/// Parsers from raw optional presentation strings into `Credential`, keeping HTTP and cookie types out of the core.
module Credential =

    /// Maximum permitted UTF-16 code-unit length of a bearer token presentation.
    [<Literal>]
    let MaxBearerLength = 4096

    /// Whether a bearer token string consists of 1..4096 visible US-ASCII characters (`0x21..0x7E`, no whitespace or controls).
    let isValidBearerToken (token: string) : bool =
        if isNull token then
            false
        else
            let len = token.Length

            if len < 1 || len > MaxBearerLength then
                false
            else
                let mutable i = 0
                let mutable ok = true

                while i < len && ok do
                    let code = int token.[i]

                    if code < 0x21 || code > 0x7E then
                        ok <- false

                    i <- i + 1

                ok

    /// Turn an optional raw session value (for example a cookie's value, or `None` when absent) into a `Credential`.
    let parseSession (rawValue: string option) : Credential =
        match rawValue with
        | Option.None -> Credential.None
        | Some raw ->
            match SessionId.tryCreate raw with
            | Some id -> Credential.Session id
            | Option.None -> Credential.Malformed

    /// Turn an optional raw bearer token value (`None` when absent) into a `Credential`.
    let parseBearer (rawToken: string option) : Credential =
        match rawToken with
        | Option.None -> Credential.None
        | Some raw ->
            if isValidBearerToken raw then
                Credential.Bearer raw
            else
                Credential.Malformed

/// The method by which a session was established (DECISIONS.md D7).
[<RequireQualifiedAccess>]
type SessionMethod =
    /// An unauthenticated visitor session.
    | Anonymous
    /// Sign-in through an external OpenID Connect provider.
    | Oidc
    /// Sign-in through a single-use emailed link.
    | Link
    /// Sign-in through a WebAuthn passkey assertion.
    | Passkey
    /// A host-supplied or test stand-in method name.
    | Custom of name: string

/// Server-held state of one session over the host's integer clock.
type SessionRecord = {
    /// The session's opaque identifier.
    Id: SessionId
    /// The signed-in subject, or `None` for an anonymous visitor session.
    Subject: Subject option
    /// The method under which this session was established.
    Method: SessionMethod
    /// Clock reading when this session record was issued.
    IssuedAt: int64
    /// Absolute expiry limit: at any clock reading `now >= ExpiresAt`, the session is expired.
    ExpiresAt: int64
    /// Clock reading when this session was last used.
    LastUsedAt: int64
    /// Maximum allowed idle span: when `IdleLimit <= 0` or `now >= LastUsedAt + IdleLimit`, the session is idle.
    IdleLimit: int64
    /// Whether this session has been revoked. Revocation wins over every time limit.
    Revoked: bool
    /// The previous session identifier for the same browser that this record replaced, if any.
    Replaced: SessionId option
}

/// Pure transitions over `SessionRecord`. Every clock reading and identifier is passed in; nothing reads the clock or
/// draws randomness.
module SessionRecord =

    /// Issue a fresh session record at clock reading `now`.
    let issue
        (id: SessionId)
        (subject: Subject option)
        (method: SessionMethod)
        (expiresAt: int64)
        (idleLimit: int64)
        (now: int64)
        : SessionRecord =
        {
            Id = id
            Subject = subject
            Method = method
            IssuedAt = now
            ExpiresAt = expiresAt
            LastUsedAt = now
            IdleLimit = idleLimit
            Revoked = false
            Replaced = Option.None
        }

    /// Issue a fresh anonymous visitor session record at clock reading `now`.
    let issueAnonymous (id: SessionId) (expiresAt: int64) (idleLimit: int64) (now: int64) : SessionRecord =
        issue id Option.None SessionMethod.Anonymous expiresAt idleLimit now

    /// Record use of a session at clock reading `now`: updates `LastUsedAt` and nothing else (`ExpiresAt` never moves).
    let recordUse (now: int64) (record: SessionRecord) : SessionRecord = { record with LastUsedAt = now }

    /// Issue a replacement session record for the same browser at clock reading `now`, recording `previous.Id` in `Replaced`.
    let replace
        (newId: SessionId)
        (subject: Subject option)
        (method: SessionMethod)
        (expiresAt: int64)
        (idleLimit: int64)
        (now: int64)
        (previous: SessionRecord)
        : SessionRecord =
        {
            Id = newId
            Subject = subject
            Method = method
            IssuedAt = now
            ExpiresAt = expiresAt
            LastUsedAt = now
            IdleLimit = idleLimit
            Revoked = false
            Replaced = Some previous.Id
        }

    /// Revoke a session record at clock reading `now`.
    let revoke (_now: int64) (record: SessionRecord) : SessionRecord = { record with Revoked = true }

/// The closed set of reasons why a credential decision was refused.
[<RequireQualifiedAccess>]
type Refusal =
    /// No credential was presented on the connection.
    | NonePresented
    /// The presented credential was syntactically malformed.
    | Malformed
    /// The presented credential matched no known record (or is an unconfigured bearer token).
    | Unknown
    /// The session record has been revoked.
    | Revoked
    /// The clock reading has reached or passed the record's absolute `ExpiresAt` limit.
    | Expired
    /// The elapsed time since `LastUsedAt` has reached or passed `IdleLimit` (or `IdleLimit <= 0`).
    | Idle

/// The total outcome of evaluating a connection's credential at a clock reading.
[<RequireQualifiedAccess>]
type Decision =
    /// Admitted as an authenticated subject.
    | Admitted of subject: Subject
    /// Admitted as an anonymous visitor session.
    | Anonymous of session: SessionId
    /// Refused with one of the six closed `Refusal` reasons.
    | Refused of reason: Refusal

/// Projections from a `Decision` to the canonical principal string forms consumer seams accept.
module Decision =

    /// Project an admitted or anonymous `Decision` to its `PrincipalForm`, or `None` when refused.
    let tryPrincipalForm (decision: Decision) : PrincipalForm option =
        match decision with
        | Decision.Admitted subject -> Some(PrincipalForm.Subject subject)
        | Decision.Anonymous session -> Some(PrincipalForm.Anonymous session)
        | Decision.Refused _ -> Option.None

    /// Project an admitted or anonymous `Decision` to its canonical principal string, or `None` when refused.
    let tryPrincipalString (decision: Decision) : string option =
        match decision with
        | Decision.Admitted subject -> Some(Subject.format subject)
        | Decision.Anonymous session -> Some(SessionId.formatAnonymous session)
        | Decision.Refused _ -> Option.None

    /// Project a `Decision` to its canonical principal string, or `""` when refused.
    let principalStringOrEmpty (decision: Decision) : string =
        match tryPrincipalString decision with
        | Some value -> value
        | Option.None -> ""

/// The total session decision function.
module Session =

    /// Overflow-free mathematical check of `idleLimit <= 0 || now >= lastUsedAt + idleLimit` over all 64-bit signed integers.
    let private isIdle (now: int64) (lastUsedAt: int64) (idleLimit: int64) : bool =
        if idleLimit <= 0L then
            true
        elif now <= lastUsedAt then
            false
        elif lastUsedAt <= System.Int64.MaxValue - idleLimit then
            now >= lastUsedAt + idleLimit
        else
            false

    /// Decide who is on a connection at clock reading `now`, given the presented `credential` and stored `record` (if any).
    /// Check order:
    /// 1. `Credential.None` -> `Refusal.NonePresented`
    /// 2. `Credential.Malformed`, or an ill-formed session id or bearer token -> `Refusal.Malformed`
    /// 3. `Credential.Bearer` (declared now, decided in a later stage) -> `Refusal.Unknown`
    /// 4. `record` is `None`, or `record.Id` does not match the presented session id -> `Refusal.Unknown`
    /// 5. `record.Revoked` -> `Refusal.Revoked` (checked before `ExpiresAt` and `IdleLimit`)
    /// 6. `now >= record.ExpiresAt` -> `Refusal.Expired` (checked before `IdleLimit`)
    /// 7. `record.IdleLimit <= 0` or `now >= record.LastUsedAt + record.IdleLimit` -> `Refusal.Idle`
    /// 8. `record.Subject = None` -> `Decision.Anonymous record.Id`; `Some s` (valid) -> `Decision.Admitted s`
    let decide (now: int64) (credential: Credential) (record: SessionRecord option) : Decision =
        match credential with
        | Credential.None -> Decision.Refused Refusal.NonePresented
        | Credential.Malformed -> Decision.Refused Refusal.Malformed
        | Credential.Bearer token ->
            if Credential.isValidBearerToken token then
                Decision.Refused Refusal.Unknown
            else
                Decision.Refused Refusal.Malformed
        | Credential.Session sessionId ->
            if not (SessionId.isValidId sessionId) then
                Decision.Refused Refusal.Malformed
            else
                match record with
                | Option.None -> Decision.Refused Refusal.Unknown
                | Some r when r.Id <> sessionId -> Decision.Refused Refusal.Unknown
                | Some r when r.Revoked -> Decision.Refused Refusal.Revoked
                | Some r when now >= r.ExpiresAt -> Decision.Refused Refusal.Expired
                | Some r when isIdle now r.LastUsedAt r.IdleLimit -> Decision.Refused Refusal.Idle
                | Some r ->
                    match r.Subject with
                    | Option.None -> Decision.Anonymous r.Id
                    | Some subject ->
                        if Subject.isValid subject then
                            Decision.Admitted subject
                        else
                            Decision.Refused Refusal.Malformed
