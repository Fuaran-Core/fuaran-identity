// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Conformance runner over `corpus/decisions.json` and `corpus/string-forms.json`, compiled and executed identically
/// on .NET and under Fable on Node.
module Fuaran.Identity.Tests.CorpusTests

open Fuaran.Identity
open Fuaran.Identity.Tests.Check
open Fuaran.Identity.Tests.Json

/// Minimal filesystem seam supplied by the .NET and Node test hosts.
type CorpusHost = {
    RootDir: Result<string, string>
    ReadUtf8: string -> string
}

let internal decodeSubject (j: JVal) : Subject = {
    Issuer = field "issuer" j |> asString
    Id = field "id" j |> asString
}

let internal decodeMethod (j: JVal) : SessionMethod =
    match j with
    | JStr "anonymous" -> SessionMethod.Anonymous
    | JStr "oidc" -> SessionMethod.Oidc
    | JStr "link" -> SessionMethod.Link
    | JStr "passkey" -> SessionMethod.Passkey
    | JObj _ -> SessionMethod.Custom(field "custom" j |> asString)
    | other -> failwithf "unknown session method in corpus: %A" other

let internal decodeRecord (j: JVal) : SessionRecord option =
    match j with
    | JNull -> None
    | JObj _ ->
        let subject =
            match field "subject" j with
            | JNull -> None
            | subObj -> Some(decodeSubject subObj)

        let replaced = field "replaced" j |> asNullableString |> Option.map SessionId

        Some {
            Id = SessionId(field "id" j |> asString)
            Subject = subject
            Method = decodeMethod (field "method" j)
            IssuedAt = field "issuedAt" j |> asInt64
            ExpiresAt = field "expiresAt" j |> asInt64
            LastUsedAt = field "lastUsedAt" j |> asInt64
            IdleLimit = field "idleLimit" j |> asInt64
            Revoked = field "revoked" j |> asBool
            Replaced = replaced
        }
    | other -> failwithf "unexpected record value in corpus: %A" other

let internal decodeCredential (j: JVal) : Credential =
    match field "kind" j |> asString with
    | "none" -> Credential.None
    | "malformed" -> Credential.Malformed
    | "session" -> Credential.Session(SessionId(field "id" j |> asString))
    | "bearer" -> Credential.Bearer(field "token" j |> asString)
    | other -> failwithf "unknown credential kind in corpus: %s" other

let private decodeRefusal (reason: string) : Refusal =
    match reason with
    | "none_presented" -> Refusal.NonePresented
    | "malformed" -> Refusal.Malformed
    | "unknown" -> Refusal.Unknown
    | "revoked" -> Refusal.Revoked
    | "expired" -> Refusal.Expired
    | "idle" -> Refusal.Idle
    | other -> failwithf "unknown refusal reason in corpus: %s" other

let private decodeExpectedDecision (j: JVal) : Decision * string =
    let form = field "principalForm" j |> asString

    match field "kind" j |> asString with
    | "admitted" -> Decision.Admitted(decodeSubject (field "subject" j)), form
    | "anonymous" -> Decision.Anonymous(SessionId(field "session" j |> asString)), form
    | "refused" -> Decision.Refused(decodeRefusal (field "reason" j |> asString)), form
    | other -> failwithf "unknown expected decision kind in corpus: %s" other

let internal decodePrincipalNode (j: JVal) : PrincipalForm =
    match field "kind" j |> asString with
    | "subject" ->
        PrincipalForm.Subject {
            Issuer = field "issuer" j |> asString
            Id = field "subjectId" j |> asString
        }
    | "anonymous" -> PrincipalForm.Anonymous(SessionId(field "session" j |> asString))
    | other -> failwithf "unknown principal kind in string-forms corpus: %s" other

let internal requireRoot (host: CorpusHost) : string =
    match host.RootDir with
    | Ok root -> root
    | Error why -> failwithf "cannot locate repository root for corpus: %s" why

let cases (host: CorpusHost) : Case list = [
    case "every vector in corpus/decisions.json matches Session.decide and Decision.principalStringOrEmpty"
    <| fun expect ->
        let root = requireRoot host
        let doc = host.ReadUtf8(root + "/corpus/decisions.json") |> parse
        equal expect "decisions schema" "fuaran-identity-decisions-v1" (field "schema" doc |> asString)
        let vectors = field "vectors" doc |> asList
        expect "decisions corpus is non-empty" (vectors.Length >= 20)

        let ids = vectors |> List.map (fun v -> field "id" v |> asString)
        equal expect "decision vector ids are unique" ids.Length (Set.ofList ids |> Set.count)

        let mutable seenReasons = Set.empty<Refusal>
        let mutable sawAdmitted = false
        let mutable sawAnonymous = false

        for vec in vectors do
            let id = field "id" vec |> asString
            let now = field "now" vec |> asInt64
            let cred = decodeCredential (field "credential" vec)
            let record = decodeRecord (field "record" vec)
            let expectedDecision, expectedForm = decodeExpectedDecision (field "expected" vec)

            let actual = Session.decide now cred record
            equal expect (sprintf "vector '%s' decision" id) expectedDecision actual

            equal
                expect
                (sprintf "vector '%s' principalStringOrEmpty" id)
                expectedForm
                (Decision.principalStringOrEmpty actual)

            match actual with
            | Decision.Admitted _ ->
                sawAdmitted <- true

                equal
                    expect
                    (sprintf "vector '%s' round-trips through PrincipalForm.tryParse" id)
                    (Decision.tryPrincipalForm actual)
                    (PrincipalForm.tryParse expectedForm)
            | Decision.Anonymous _ ->
                sawAnonymous <- true

                equal
                    expect
                    (sprintf "vector '%s' round-trips through PrincipalForm.tryParse" id)
                    (Decision.tryPrincipalForm actual)
                    (PrincipalForm.tryParse expectedForm)
            | Decision.Refused r ->
                seenReasons <- Set.add r seenReasons

                equal
                    expect
                    (sprintf "vector '%s' tryPrincipalString is None" id)
                    None
                    (Decision.tryPrincipalString actual)

        expect "corpus covers Admitted" sawAdmitted
        expect "corpus covers Anonymous" sawAnonymous

        let allRefusals =
            set [
                Refusal.NonePresented
                Refusal.Malformed
                Refusal.Unknown
                Refusal.Revoked
                Refusal.Expired
                Refusal.Idle
            ]

        equal expect "corpus covers all six closed Refusal reasons" allRefusals seenReasons

    case
        "every vector in corpus/string-forms.json round-trips, distinguishes distinct pairs, and rejects invalid inputs"
    <| fun expect ->
        let root = requireRoot host
        let doc = host.ReadUtf8(root + "/corpus/string-forms.json") |> parse
        equal expect "string-forms schema" "fuaran-identity-string-forms-v1" (field "schema" doc |> asString)

        let roundTrips = field "roundTrip" doc |> asList
        expect "roundTrip vectors non-empty" (roundTrips.Length >= 8)

        for entry in roundTrips do
            let id = field "id" entry |> asString
            let expectedFormatted = field "formatted" entry |> asString
            let form = decodePrincipalNode entry

            equal
                expect
                (sprintf "roundTrip '%s' PrincipalForm.format" id)
                expectedFormatted
                (PrincipalForm.format form)

            equal
                expect
                (sprintf "roundTrip '%s' PrincipalForm.tryParse" id)
                (Some form)
                (PrincipalForm.tryParse expectedFormatted)

            match form with
            | PrincipalForm.Subject subject ->
                equal expect (sprintf "roundTrip '%s' Subject.format" id) expectedFormatted (Subject.format subject)

                equal
                    expect
                    (sprintf "roundTrip '%s' Subject.tryParse" id)
                    (Some subject)
                    (Subject.tryParse expectedFormatted)

                equal
                    expect
                    (sprintf "roundTrip '%s' rejected by SessionId.tryParseAnonymous" id)
                    None
                    (SessionId.tryParseAnonymous expectedFormatted)
            | PrincipalForm.Anonymous session ->
                equal
                    expect
                    (sprintf "roundTrip '%s' SessionId.formatAnonymous" id)
                    expectedFormatted
                    (SessionId.formatAnonymous session)

                equal
                    expect
                    (sprintf "roundTrip '%s' SessionId.tryParseAnonymous" id)
                    (Some session)
                    (SessionId.tryParseAnonymous expectedFormatted)

                equal
                    expect
                    (sprintf "roundTrip '%s' rejected by Subject.tryParse" id)
                    None
                    (Subject.tryParse expectedFormatted)

        let pairs = field "distinctPairs" doc |> asList
        expect "distinctPairs vectors non-empty" (pairs.Length >= 8)

        for pair in pairs do
            let id = field "id" pair |> asString
            let left = decodePrincipalNode (field "left" pair)
            let right = decodePrincipalNode (field "right" pair)
            expect (sprintf "distinctPair '%s' inputs are distinct values" id) (left <> right)
            let leftStr = PrincipalForm.format left
            let rightStr = PrincipalForm.format right

            expect
                (sprintf "distinctPair '%s' formatted forms must differ ('%s' vs '%s')" id leftStr rightStr)
                (leftStr <> rightStr)

        let invalids = field "invalid" doc |> asList
        expect "invalid vectors non-empty" (invalids.Length >= 10)

        for inv in invalids do
            let id = field "id" inv |> asString
            let input = field "input" inv |> asString
            equal expect (sprintf "invalid '%s' Subject.tryParse" id) None (Subject.tryParse input)

            equal
                expect
                (sprintf "invalid '%s' SessionId.tryParseAnonymous" id)
                None
                (SessionId.tryParseAnonymous input)

            equal expect (sprintf "invalid '%s' PrincipalForm.tryParse" id) None (PrincipalForm.tryParse input)

        let presentations = field "presentations" doc |> asList
        expect "presentations vectors non-empty" (presentations.Length >= 8)

        for pres in presentations do
            let id = field "id" pres |> asString
            let channel = field "channel" pres |> asString
            let raw = field "raw" pres |> asNullableString
            let want = field "expectedCredential" pres |> asString

            let actual =
                match channel with
                | "session" -> Credential.parseSession raw
                | "bearer" -> Credential.parseBearer raw
                | other -> failwithf "unknown presentation channel '%s'" other

            let actualTag =
                match actual with
                | Credential.None -> "none"
                | Credential.Session _ -> "session"
                | Credential.Bearer _ -> "bearer"
                | Credential.Malformed -> "malformed"

            equal expect (sprintf "presentation '%s'" id) want actualTag
]
