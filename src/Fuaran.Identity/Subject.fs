// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

namespace Fuaran.Identity

/// Internal token-syntax check shared by opaque session and flow identifiers: 1 to 256 RFC 3986 unreserved
/// ASCII characters (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`).
module internal Identifier =

    [<Literal>]
    let MaxLength = 256

    let isUnreservedAscii (c: char) : bool =
        (c >= 'A' && c <= 'Z')
        || (c >= 'a' && c <= 'z')
        || (c >= '0' && c <= '9')
        || c = '-'
        || c = '.'
        || c = '_'
        || c = '~'

    let isValidToken (text: string) : bool =
        if isNull text then
            false
        else
            let len = text.Length

            if len < 1 || len > MaxLength then
                false
            else
                let mutable i = 0
                let mutable ok = true

                while i < len && ok do
                    if not (isUnreservedAscii text.[i]) then
                        ok <- false

                    i <- i + 1

                ok

/// An opaque session identifier minted by the host.
type SessionId = SessionId of string

/// Operations and canonical string forms for opaque session identifiers.
module SessionId =

    /// Maximum permitted UTF-16 code-unit length of a well-formed session identifier.
    [<Literal>]
    let MaxLength = 256

    /// Whether raw text is a well-formed session identifier (1..256 RFC 3986 unreserved ASCII characters).
    let isValid (text: string) : bool = Identifier.isValidToken text

    /// Whether a `SessionId` value holds a well-formed session identifier token.
    let isValidId (SessionId text) : bool = Identifier.isValidToken text

    /// Construct a `SessionId` when `text` is well-formed, or `None` otherwise.
    let tryCreate (text: string) : SessionId option =
        if Identifier.isValidToken text then
            Some(SessionId text)
        else
            None

    /// Extract the underlying identifier string.
    let value (SessionId text) : string = text

    /// The canonical string form of an anonymous visitor's session (`anon:<id>`).
    /// Always begins with `'a'`, so it never equals any subject's string form (which begins with an ASCII digit).
    let formatAnonymous (SessionId text) : string = "anon:" + text

    /// Parse the canonical anonymous-session string form (`anon:<id>`) back to a well-formed `SessionId`.
    let tryParseAnonymous (text: string) : SessionId option =
        if isNull text then
            None
        else
            let len = text.Length

            if
                len > 5
                && text.[0] = 'a'
                && text.[1] = 'n'
                && text.[2] = 'o'
                && text.[3] = 'n'
                && text.[4] = ':'
            then
                tryCreate (text.Substring 5)
            else
                None

/// An authenticated party: the issuer that vouched for it and its identifier within that issuer.
type Subject = {
    /// Non-empty identifier of the issuing authority (for example an OpenID Connect issuer URL).
    Issuer: string
    /// Non-empty subject identifier scoped within `Issuer`.
    Id: string
}

/// Operations and canonical injective string form for `Subject`.
module Subject =

    /// Whether `subject` carries both a non-empty `Issuer` and a non-empty `Id`.
    let isValid (subject: Subject) : bool =
        not (isNull subject.Issuer)
        && subject.Issuer.Length >= 1
        && not (isNull subject.Id)
        && subject.Id.Length >= 1

    /// Construct a `Subject` when both `issuer` and `id` are non-empty, or `None` otherwise.
    let tryCreate (issuer: string) (id: string) : Subject option =
        let candidate = { Issuer = issuer; Id = id }
        if isValid candidate then Some candidate else None

    /// Format a `Subject` into its injective canonical string form `<issuer-utf16-length>:<issuer><id>`.
    /// Begins with an ASCII digit (`'0'..'9'`), so it is disjoint from every anonymous session form (`anon:<id>`).
    let format (subject: Subject) : string =
        let issuer = if isNull subject.Issuer then "" else subject.Issuer
        let id = if isNull subject.Id then "" else subject.Id
        string issuer.Length + ":" + issuer + id

    /// Parse a canonical subject string form `<issuer-utf16-length>:<issuer><id>` back into a valid `Subject`.
    /// Requires a canonical positive base-10 length with no leading zero, followed by `':'`, `Issuer` of that exact
    /// UTF-16 code-unit length, and a non-empty `Id`.
    let tryParse (text: string) : Subject option =
        if isNull text then
            None
        else
            let totalLen = text.Length

            if totalLen < 4 || text.[0] < '1' || text.[0] > '9' then
                None
            else
                let mutable i = 0
                let mutable acc = 0L
                let mutable overflow = false

                while i < totalLen && text.[i] >= '0' && text.[i] <= '9' && not overflow do
                    let digit = int64 (int text.[i] - int '0')
                    acc <- acc * 10L + digit

                    if acc > int64 totalLen then
                        overflow <- true

                    i <- i + 1

                if overflow || i >= totalLen || text.[i] <> ':' then
                    None
                else
                    let issuerLen = int acc
                    let idStart = i + 1 + issuerLen

                    if issuerLen < 1 || idStart >= totalLen then
                        None
                    else
                        let issuer = text.Substring(i + 1, issuerLen)
                        let id = text.Substring idStart
                        Some { Issuer = issuer; Id = id }

/// Either of the two disjoint principal string forms: an authenticated subject or an anonymous session.
[<RequireQualifiedAccess>]
type PrincipalForm =
    /// An authenticated subject (`<issuer-utf16-length>:<issuer><id>`).
    | Subject of subject: Subject
    /// An anonymous visitor session (`anon:<session-id>`).
    | Anonymous of session: SessionId

/// Formatting and parsing across both disjoint principal string forms.
module PrincipalForm =

    /// Render a `PrincipalForm` into its canonical string representation.
    let format (form: PrincipalForm) : string =
        match form with
        | PrincipalForm.Subject subject -> Subject.format subject
        | PrincipalForm.Anonymous session -> SessionId.formatAnonymous session

    /// Parse a canonical principal string back into either `PrincipalForm.Subject` or `PrincipalForm.Anonymous`.
    let tryParse (text: string) : PrincipalForm option =
        if isNull text || text.Length = 0 then
            None
        elif text.[0] >= '1' && text.[0] <= '9' then
            Subject.tryParse text |> Option.map PrincipalForm.Subject
        elif text.[0] = 'a' then
            SessionId.tryParseAnonymous text |> Option.map PrincipalForm.Anonymous
        else
            None
