// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Differential test family (`Proofs.Oracle`) holding the shipped `Fuaran.Identity` session kernel and string forms
/// against the Custard-extracted F* `SessionModel` oracle over 100% of `corpus/decisions.json`, 100% of
/// `corpus/string-forms.json`, and seeded multi-step session sequences on both .NET and Fable/Node, with a non-vacuity
/// coverage check and explicit perturbed-decision go-red probes.
module Fuaran.Identity.Tests.SessionDifferential

open System
open Fuaran.Identity
open Fuaran.Identity.Tests.Check
open Fuaran.Identity.Tests.CorpusTests
open Fuaran.Identity.Tests.Json

(* ───────────────────────────────────────────────────────────────────
   Bijections between `Fuaran.Identity` and `SessionModel`
   ─────────────────────────────────────────────────────────────────── *)

let private toModelText (s: string) : bigint list =
    if isNull s then
        []
    else
        let last = s.Length - 1

        [
            for i = 0 to last do
                yield bigint (int s.[i])
        ]

let private ofModelText (cs: bigint list) : string =
    String([| for c in cs -> char (int c) |])

let private toModelOpt (f: 'a -> 'b) (optVal: 'a option) : SessionModel.opt<'b> =
    match optVal with
    | None -> SessionModel.ONone
    | Some x -> SessionModel.OSome(f x)

let private ofModelOpt (f: 'a -> 'b) (optVal: SessionModel.opt<'a>) : 'b option =
    match optVal with
    | SessionModel.ONone -> None
    | SessionModel.OSome x -> Some(f x)

let private toModelSubject (s: Subject) : SessionModel.subject = {
    s_issuer = toModelText s.Issuer
    s_id = toModelText s.Id
}

let private ofModelSubject (s: SessionModel.subject) : Subject = {
    Issuer = ofModelText s.s_issuer
    Id = ofModelText s.s_id
}

let private toModelSessionId (SessionId s) : bigint list = toModelText s

let private ofModelSessionId (cs: bigint list) : SessionId = SessionId(ofModelText cs)

let private toModelPrincipal (p: PrincipalForm) : SessionModel.principal_form =
    match p with
    | PrincipalForm.Subject s -> SessionModel.PSubject(toModelSubject s)
    | PrincipalForm.Anonymous sid -> SessionModel.PAnonymous(toModelSessionId sid)

let private ofModelPrincipal (p: SessionModel.principal_form) : PrincipalForm =
    match p with
    | SessionModel.PSubject s -> PrincipalForm.Subject(ofModelSubject s)
    | SessionModel.PAnonymous sid -> PrincipalForm.Anonymous(ofModelSessionId sid)

let private toModelCredential (c: Credential) : SessionModel.credential =
    match c with
    | Credential.None -> SessionModel.CNone
    | Credential.Session sid -> SessionModel.CSession(toModelSessionId sid)
    | Credential.Bearer tok -> SessionModel.CBearer(toModelText tok)
    | Credential.Malformed -> SessionModel.CMalformed

let private ofModelCredential (c: SessionModel.credential) : Credential =
    match c with
    | SessionModel.CNone -> Credential.None
    | SessionModel.CSession sid -> Credential.Session(ofModelSessionId sid)
    | SessionModel.CBearer tok -> Credential.Bearer(ofModelText tok)
    | SessionModel.CMalformed -> Credential.Malformed

let private toModelMethod (m: SessionMethod) : SessionModel.session_method =
    match m with
    | SessionMethod.Anonymous -> SessionModel.MAnonymous
    | SessionMethod.Oidc -> SessionModel.MOidc
    | SessionMethod.Link -> SessionModel.MLink
    | SessionMethod.Passkey -> SessionModel.MPasskey
    | SessionMethod.Custom name -> SessionModel.MCustom(toModelText name)

let private ofModelMethod (m: SessionModel.session_method) : SessionMethod =
    match m with
    | SessionModel.MAnonymous -> SessionMethod.Anonymous
    | SessionModel.MOidc -> SessionMethod.Oidc
    | SessionModel.MLink -> SessionMethod.Link
    | SessionModel.MPasskey -> SessionMethod.Passkey
    | SessionModel.MCustom name -> SessionMethod.Custom(ofModelText name)

let private toModelRecord (r: SessionRecord) : SessionModel.session_record = {
    sr_id = toModelSessionId r.Id
    sr_subject = toModelOpt toModelSubject r.Subject
    sr_method = toModelMethod r.Method
    sr_issued_at = bigint r.IssuedAt
    sr_expires_at = bigint r.ExpiresAt
    sr_last_used_at = bigint r.LastUsedAt
    sr_idle_limit = bigint r.IdleLimit
    sr_revoked = r.Revoked
    sr_replaced = toModelOpt toModelSessionId r.Replaced
}

let private ofModelRecord (r: SessionModel.session_record) : SessionRecord = {
    Id = ofModelSessionId r.sr_id
    Subject = ofModelOpt ofModelSubject r.sr_subject
    Method = ofModelMethod r.sr_method
    IssuedAt = int64 r.sr_issued_at
    ExpiresAt = int64 r.sr_expires_at
    LastUsedAt = int64 r.sr_last_used_at
    IdleLimit = int64 r.sr_idle_limit
    Revoked = r.sr_revoked
    Replaced = ofModelOpt ofModelSessionId r.sr_replaced
}

let private ofModelRefusal (r: SessionModel.refusal) : Refusal =
    match r with
    | SessionModel.RNonePresented -> Refusal.NonePresented
    | SessionModel.RMalformed -> Refusal.Malformed
    | SessionModel.RUnknown -> Refusal.Unknown
    | SessionModel.RRevoked -> Refusal.Revoked
    | SessionModel.RExpired -> Refusal.Expired
    | SessionModel.RIdle -> Refusal.Idle

let private ofModelDecision (d: SessionModel.decision) : Decision =
    match d with
    | SessionModel.DAdmitted subj -> Decision.Admitted(ofModelSubject subj)
    | SessionModel.DAnonymous sid -> Decision.Anonymous(ofModelSessionId sid)
    | SessionModel.DRefused reason -> Decision.Refused(ofModelRefusal reason)

(* ───────────────────────────────────────────────────────────────────
   Deterministic host-neutral xorshift32 generator (portable across
   .NET and Fable/Node without System.Random differences)
   ─────────────────────────────────────────────────────────────────── *)

type private Rng(seed: int) =
    let mutable state = if seed = 0 then 0x6D2B79F5u else uint32 seed

    member _.NextUInt32() : uint32 =
        let mutable x = state
        x <- x ^^^ (x <<< 13)
        x <- x ^^^ (x >>> 17)
        x <- x ^^^ (x <<< 5)
        state <- x
        x

    member this.NextInt(bound: int) : int = int (this.NextUInt32() % uint32 bound)

    member this.NextRange(lo: int, hi: int) : int = lo + this.NextInt(hi - lo + 1)

    member this.Pick(items: 'T array) : 'T = items.[this.NextInt items.Length]

let private unreservedAlphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~".ToCharArray()

let private bearerAlphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/=:$!#*".ToCharArray()

let private subjectChunks = [|
    "stub"
    "anon"
    "https://idp.example.test"
    "12:nested"
    "a:b"
    ":s1"
    "alice"
    "user:42/profile"
    "\u03BB"
    "\uD83D\uDD11"
    "0:id"
|]

let private badSessionIds = [| ""; "sess 01"; "a;b"; "anon:id"; "\t"; String('x', 257) |]

let private badBearerTokens = [| ""; "tok with space"; "bad\ntok"; "\u0000"; "\u03BB"; String('b', 4097) |]

let private genValidSessionId (rng: Rng) : SessionId =
    let length =
        match rng.NextInt 8 with
        | 0 -> 1
        | 1 -> 256
        | _ -> rng.NextRange(2, 24)

    let chars = Array.init length (fun _ -> rng.Pick unreservedAlphabet)
    SessionId(String chars)

let private genValidBearer (rng: Rng) : string =
    let length =
        match rng.NextInt 8 with
        | 0 -> 1
        | 1 -> 256
        | _ -> rng.NextRange(4, 40)

    String(Array.init length (fun _ -> rng.Pick bearerAlphabet))

let private genSubjectOption (rng: Rng) : Subject option =
    match rng.NextInt 6 with
    | 0 -> None
    | 1 ->
        // Include occasional invalid subjects inside a stored record to test step 8c refusal parity.
        Some {
            Issuer = if rng.NextInt 2 = 0 then "" else rng.Pick subjectChunks
            Id = if rng.NextInt 2 = 0 then "" else rng.Pick subjectChunks
        }
    | _ ->
        Some {
            Issuer = rng.Pick subjectChunks + string (rng.NextInt 20)
            Id = rng.Pick subjectChunks
        }

let private genMethod (rng: Rng) : SessionMethod =
    match rng.NextInt 5 with
    | 0 -> SessionMethod.Anonymous
    | 1 -> SessionMethod.Oidc
    | 2 -> SessionMethod.Link
    | 3 -> SessionMethod.Passkey
    | _ -> SessionMethod.Custom("m-" + string (rng.NextInt 10))

type private Tally = {
    mutable Admitted: int
    mutable Anonymous: int
    mutable Refusals: Set<Refusal>
    mutable Issued: int
    mutable Used: int
    mutable Replaced: int
    mutable RevokedActs: int
    mutable RoundTrips: int
    mutable InvalidRejects: int
}

let private freshTally () : Tally = {
    Admitted = 0
    Anonymous = 0
    Refusals = Set.empty
    Issued = 0
    Used = 0
    Replaced = 0
    RevokedActs = 0
    RoundTrips = 0
    InvalidRejects = 0
}

/// Compare a candidate `decideFn` against `SessionModel.decide` over generated multi-step lifecycles, returning all
/// mismatches found and recording reached classes into `tally`.
let private runDifferentialWith
    (seed: int)
    (decideFn: int64 -> Credential -> SessionRecord option -> Decision)
    (tally: Tally)
    : string list =
    let failures = ResizeArray<string>()

    let checkEq (label: string) (expected: 'T) (actual: 'T) =
        if expected <> actual then
            failures.Add(sprintf "[seed %d] %s: expected %A, got %A" seed label expected actual)

    let rng = Rng seed

    let probeDecision (tag: string) (now: int64) (cred: Credential) (recOpt: SessionRecord option) =
        let libDecision = decideFn now cred recOpt

        let modelDecision =
            SessionModel.decide (bigint now) (toModelCredential cred) (toModelOpt toModelRecord recOpt)

        let modelAsLib = ofModelDecision modelDecision
        checkEq (tag + " decide") modelAsLib libDecision

        match libDecision with
        | Decision.Admitted _ -> tally.Admitted <- tally.Admitted + 1
        | Decision.Anonymous _ -> tally.Anonymous <- tally.Anonymous + 1
        | Decision.Refused r -> tally.Refusals <- Set.add r tally.Refusals

        // When using the real library decision, also compare principal-form projections against the model.
        let libForm = Decision.tryPrincipalForm libDecision

        let modelForm =
            SessionModel.try_principal_form modelDecision |> ofModelOpt ofModelPrincipal

        checkEq (tag + " tryPrincipalForm") modelForm libForm

        let libStr = Decision.tryPrincipalString libDecision

        let modelStr =
            SessionModel.try_principal_string modelDecision |> ofModelOpt ofModelText

        checkEq (tag + " tryPrincipalString") modelStr libStr

        let libOrEmpty = Decision.principalStringOrEmpty libDecision

        let modelOrEmpty =
            SessionModel.principal_string_or_empty modelDecision |> ofModelText

        checkEq (tag + " principalStringOrEmpty") modelOrEmpty libOrEmpty

    // 1. Overflow-boundary clock and idle-limit probes across Int64 extremes.
    let boundarySid = SessionId "sess-int64-boundary"

    let boundaryRecords = [
        SessionRecord.issue
            boundarySid
            (Some { Issuer = "stub"; Id = "alice" })
            SessionMethod.Oidc
            Int64.MaxValue
            1000L
            (Int64.MaxValue - 500L)
        SessionRecord.issue boundarySid None SessionMethod.Anonymous 1000L Int64.MaxValue Int64.MinValue
        SessionRecord.issue
            boundarySid
            (Some { Issuer = "stub"; Id = "bob" })
            SessionMethod.Passkey
            Int64.MaxValue
            0L
            0L
    ]

    let boundaryClocks = [
        Int64.MinValue
        Int64.MinValue + 1L
        -1L
        0L
        999L
        1000L
        Int64.MaxValue - 500L
        Int64.MaxValue - 1L
        Int64.MaxValue
    ]

    for r in boundaryRecords do
        for clk in boundaryClocks do
            probeDecision "int64-boundary" clk (Credential.Session boundarySid) (Some r)

    // 2. Generated multi-step session lifecycles (48 sequences x 8 steps per seed).
    for seqIdx = 0 to 47 do
        let sid0 = genValidSessionId rng
        let subj0 = genSubjectOption rng
        let meth0 = genMethod rng
        let t0 = int64 (rng.NextRange(-2000, 5000))
        let exp0 = t0 + int64 (rng.NextRange(-50, 1200))
        let idle0 = int64 (rng.NextRange(-10, 400))

        let mutable libRec =
            if subj0.IsNone && meth0 = SessionMethod.Anonymous then
                SessionRecord.issueAnonymous sid0 exp0 idle0 t0
            else
                SessionRecord.issue sid0 subj0 meth0 exp0 idle0 t0

        let mutable modRec =
            if subj0.IsNone && meth0 = SessionMethod.Anonymous then
                SessionModel.issue_anonymous (toModelSessionId sid0) (bigint exp0) (bigint idle0) (bigint t0)
            else
                SessionModel.issue
                    (toModelSessionId sid0)
                    (toModelOpt toModelSubject subj0)
                    (toModelMethod meth0)
                    (bigint exp0)
                    (bigint idle0)
                    (bigint t0)

        tally.Issued <- tally.Issued + 1
        checkEq (sprintf "seq %d issue" seqIdx) (ofModelRecord modRec) libRec

        for stepIdx = 0 to 7 do
            let tag = sprintf "seq %d step %d" seqIdx stepIdx

            // Transition act
            match rng.NextInt 5 with
            | 0
            | 1 ->
                let tUse = libRec.LastUsedAt + int64 (rng.NextRange(-20, 500))
                libRec <- SessionRecord.recordUse tUse libRec
                modRec <- SessionModel.record_use (bigint tUse) modRec
                tally.Used <- tally.Used + 1
                checkEq (tag + " recordUse") (ofModelRecord modRec) libRec
            | 2 ->
                let newId = genValidSessionId rng
                let newSubj = genSubjectOption rng
                let newMeth = genMethod rng
                let tRep = libRec.LastUsedAt + int64 (rng.NextRange(0, 300))
                let newExp = tRep + int64 (rng.NextRange(1, 1000))
                let newIdle = int64 (rng.NextRange(-5, 300))
                libRec <- SessionRecord.replace newId newSubj newMeth newExp newIdle tRep libRec

                modRec <-
                    SessionModel.replace
                        (toModelSessionId newId)
                        (toModelOpt toModelSubject newSubj)
                        (toModelMethod newMeth)
                        (bigint newExp)
                        (bigint newIdle)
                        (bigint tRep)
                        modRec

                tally.Replaced <- tally.Replaced + 1
                checkEq (tag + " replace") (ofModelRecord modRec) libRec
            | 3 ->
                let tRev = libRec.LastUsedAt + int64 (rng.NextRange(0, 200))
                libRec <- SessionRecord.revoke tRev libRec
                modRec <- SessionModel.revoke (bigint tRev) modRec
                tally.RevokedActs <- tally.RevokedActs + 1
                checkEq (tag + " revoke") (ofModelRecord modRec) libRec
            | _ -> ()

            // Probe clocks around IssuedAt, LastUsedAt + IdleLimit, and ExpiresAt
            let clocks = [
                libRec.LastUsedAt
                libRec.LastUsedAt + libRec.IdleLimit - 1L
                libRec.LastUsedAt + libRec.IdleLimit
                libRec.ExpiresAt - 1L
                libRec.ExpiresAt
                libRec.ExpiresAt + 100L
            ]

            let probeClk = clocks.[rng.NextInt clocks.Length]

            let cred =
                match rng.NextInt 8 with
                | 0 -> Credential.None
                | 1 -> Credential.Malformed
                | 2 -> Credential.Bearer(genValidBearer rng)
                | 3 -> Credential.Bearer(rng.Pick badBearerTokens)
                | 4 -> Credential.Session(SessionId(rng.Pick badSessionIds))
                | 5 -> Credential.Session(genValidSessionId rng)
                | _ -> Credential.Session libRec.Id

            let suppliedRecord = if rng.NextInt 6 = 0 then None else Some libRec

            probeDecision tag probeClk cred suppliedRecord

    // 3. Generated string-form formatting, parsing, and raw presentation checks.
    for strIdx = 0 to 63 do
        let tag = sprintf "str %d" strIdx
        let iss = rng.Pick subjectChunks + (if rng.NextInt 3 = 0 then "" else string strIdx)
        let subId = rng.Pick subjectChunks
        let subj = { Issuer = iss; Id = subId }

        let libValidSubj = Subject.isValid subj
        let modValidSubj = SessionModel.is_valid_subject (toModelSubject subj)
        checkEq (tag + " Subject.isValid") modValidSubj libValidSubj

        let libFmtSubj = Subject.format subj
        let modFmtSubj = SessionModel.format_subject (toModelSubject subj) |> ofModelText
        checkEq (tag + " Subject.format") modFmtSubj libFmtSubj

        let libParsedSubj = Subject.tryParse libFmtSubj

        let modParsedSubj =
            SessionModel.try_parse_subject (toModelText libFmtSubj)
            |> ofModelOpt ofModelSubject

        checkEq (tag + " Subject.tryParse") modParsedSubj libParsedSubj

        let libParsedPrin = PrincipalForm.tryParse libFmtSubj

        let modParsedPrin =
            SessionModel.try_parse_principal (toModelText libFmtSubj)
            |> ofModelOpt ofModelPrincipal

        checkEq (tag + " PrincipalForm.tryParse(subject)") modParsedPrin libParsedPrin

        if libValidSubj then
            tally.RoundTrips <- tally.RoundTrips + 1

        let anonSid = genValidSessionId rng
        let libFmtAnon = SessionId.formatAnonymous anonSid

        let modFmtAnon =
            SessionModel.format_anonymous (toModelSessionId anonSid) |> ofModelText

        checkEq (tag + " SessionId.formatAnonymous") modFmtAnon libFmtAnon

        checkEq
            (tag + " SessionId.tryParseAnonymous")
            (SessionModel.try_parse_anonymous (toModelText libFmtAnon)
             |> ofModelOpt ofModelSessionId)
            (SessionId.tryParseAnonymous libFmtAnon)

        checkEq
            (tag + " PrincipalForm.tryParse(anon)")
            (SessionModel.try_parse_principal (toModelText libFmtAnon)
             |> ofModelOpt ofModelPrincipal)
            (PrincipalForm.tryParse libFmtAnon)

        let corrupted =
            match strIdx % 7 with
            | 0 -> "04:stubalice"
            | 1 -> "0:alice"
            | 2 -> "99:short"
            | 3 -> "anon:" + rng.Pick badSessionIds
            | 4 -> "ANON:sess-1"
            | 5 -> "99999999999999999999999:stubalice"
            | _ -> ""

        let libBad = PrincipalForm.tryParse corrupted

        let modBad =
            SessionModel.try_parse_principal (toModelText corrupted)
            |> ofModelOpt ofModelPrincipal

        checkEq (tag + " corrupted PrincipalForm.tryParse") modBad libBad

        if libBad.IsNone then
            tally.InvalidRejects <- tally.InvalidRejects + 1

        let rawCookie =
            match strIdx % 3 with
            | 0 -> None
            | 1 -> Some(SessionId.value anonSid)
            | _ -> Some(rng.Pick badSessionIds)

        checkEq
            (tag + " Credential.parseSession")
            (SessionModel.parse_session (toModelOpt toModelText rawCookie)
             |> ofModelCredential)
            (Credential.parseSession rawCookie)

        let rawBearer =
            match strIdx % 3 with
            | 0 -> None
            | 1 -> Some(genValidBearer rng)
            | _ -> Some(rng.Pick badBearerTokens)

        checkEq
            (tag + " Credential.parseBearer")
            (SessionModel.parse_bearer (toModelOpt toModelText rawBearer)
             |> ofModelCredential)
            (Credential.parseBearer rawBearer)

    List.ofSeq failures

let internal caseNames: string list = [
    "the extracted SessionModel oracle and Fuaran.Identity agree on every vector in corpus/decisions.json"
    "the extracted SessionModel oracle and Fuaran.Identity agree on every vector in corpus/string-forms.json"
    "the extracted SessionModel oracle and Fuaran.Identity agree over generated session sequences and string forms, seed 20261218"
    "the extracted SessionModel oracle and Fuaran.Identity agree over generated session sequences and string forms, seed 4099"
    "the extracted SessionModel oracle and Fuaran.Identity agree over generated session sequences and string forms, seed 73"
    "the generated differential sequences reach Admitted, Anonymous, every closed Refusal reason, and all four record acts"
    "the differential fails a perturbed session decision (expiry boundary off-by-one or revocation ignored)"
]

let cases (host: CorpusHost) : Case list = [
    yield
        case
            "the extracted SessionModel oracle and Fuaran.Identity agree on every vector in corpus/decisions.json"
            (fun expect ->
                let root = requireRoot host
                let doc = host.ReadUtf8(root + "/corpus/decisions.json") |> parse
                let vectors = field "vectors" doc |> asList
                expect "decisions corpus has at least 20 vectors" (vectors.Length >= 20)

                for vec in vectors do
                    let id = field "id" vec |> asString
                    let now = field "now" vec |> asInt64
                    let cred = decodeCredential (field "credential" vec)
                    let record = decodeRecord (field "record" vec)

                    let libDecision = Session.decide now cred record

                    let modDecision =
                        SessionModel.decide (bigint now) (toModelCredential cred) (toModelOpt toModelRecord record)

                    equal
                        expect
                        (sprintf "corpus decision '%s' oracle vs library" id)
                        libDecision
                        (ofModelDecision modDecision)

                    equal
                        expect
                        (sprintf "corpus decision '%s' principalStringOrEmpty oracle vs library" id)
                        (Decision.principalStringOrEmpty libDecision)
                        (SessionModel.principal_string_or_empty modDecision |> ofModelText)

                    equal
                        expect
                        (sprintf "corpus decision '%s' tryPrincipalForm oracle vs library" id)
                        (Decision.tryPrincipalForm libDecision)
                        (SessionModel.try_principal_form modDecision |> ofModelOpt ofModelPrincipal))

    yield
        case
            "the extracted SessionModel oracle and Fuaran.Identity agree on every vector in corpus/string-forms.json"
            (fun expect ->
                let root = requireRoot host
                let doc = host.ReadUtf8(root + "/corpus/string-forms.json") |> parse

                for entry in field "roundTrip" doc |> asList do
                    let id = field "id" entry |> asString
                    let form = decodePrincipalNode entry
                    let libFormatted = PrincipalForm.format form

                    let modFormatted =
                        SessionModel.format_principal (toModelPrincipal form) |> ofModelText

                    equal expect (sprintf "roundTrip '%s' format oracle vs library" id) libFormatted modFormatted

                    equal
                        expect
                        (sprintf "roundTrip '%s' tryParse oracle vs library" id)
                        (PrincipalForm.tryParse libFormatted)
                        (SessionModel.try_parse_principal (toModelText libFormatted)
                         |> ofModelOpt ofModelPrincipal)

                for pair in field "distinctPairs" doc |> asList do
                    let id = field "id" pair |> asString

                    let left =
                        decodePrincipalNode (field "left" pair)
                        |> toModelPrincipal
                        |> SessionModel.format_principal

                    let right =
                        decodePrincipalNode (field "right" pair)
                        |> toModelPrincipal
                        |> SessionModel.format_principal

                    expect (sprintf "distinctPair '%s' oracle formats remain distinct" id) (left <> right)

                for inv in field "invalid" doc |> asList do
                    let id = field "id" inv |> asString
                    let input = field "input" inv |> asString
                    let raw = toModelText input

                    equal
                        expect
                        (sprintf "invalid '%s' Subject.tryParse oracle vs library" id)
                        (Subject.tryParse input)
                        (SessionModel.try_parse_subject raw |> ofModelOpt ofModelSubject)

                    equal
                        expect
                        (sprintf "invalid '%s' SessionId.tryParseAnonymous oracle vs library" id)
                        (SessionId.tryParseAnonymous input)
                        (SessionModel.try_parse_anonymous raw |> ofModelOpt ofModelSessionId)

                    equal
                        expect
                        (sprintf "invalid '%s' PrincipalForm.tryParse oracle vs library" id)
                        (PrincipalForm.tryParse input)
                        (SessionModel.try_parse_principal raw |> ofModelOpt ofModelPrincipal)

                for pres in field "presentations" doc |> asList do
                    let id = field "id" pres |> asString
                    let channel = field "channel" pres |> asString
                    let raw = field "raw" pres |> asNullableString
                    let modRaw = toModelOpt toModelText raw

                    let libCred, modCred =
                        match channel with
                        | "session" ->
                            Credential.parseSession raw, SessionModel.parse_session modRaw |> ofModelCredential
                        | "bearer" -> Credential.parseBearer raw, SessionModel.parse_bearer modRaw |> ofModelCredential
                        | other -> failwithf "unknown channel '%s'" other

                    equal expect (sprintf "presentation '%s' credential parser oracle vs library" id) libCred modCred)

    for seed in [ 20261218; 4099; 73 ] do
        yield
            case
                (sprintf
                    "the extracted SessionModel oracle and Fuaran.Identity agree over generated session sequences and string forms, seed %d"
                    seed)
                (fun expect ->
                    let tally = freshTally ()

                    for failure in runDifferentialWith seed Session.decide tally do
                        expect failure false)

    yield
        case
            "the generated differential sequences reach Admitted, Anonymous, every closed Refusal reason, and all four record acts"
            (fun expect ->
                let tally = freshTally ()

                for seed in [ 20261218; 4099; 73 ] do
                    for failure in runDifferentialWith seed Session.decide tally do
                        expect failure false

                expect "reached Admitted decisions" (tally.Admitted > 0)
                expect "reached Anonymous decisions" (tally.Anonymous > 0)
                expect "exercised issue acts" (tally.Issued > 0)
                expect "exercised recordUse acts" (tally.Used > 0)
                expect "exercised replace acts" (tally.Replaced > 0)
                expect "exercised revoke acts" (tally.RevokedActs > 0)
                expect "exercised string-form round-trips" (tally.RoundTrips > 0)
                expect "exercised invalid string-form rejections" (tally.InvalidRejects > 0)

                let allRefusals =
                    set [
                        Refusal.NonePresented
                        Refusal.Malformed
                        Refusal.Unknown
                        Refusal.Revoked
                        Refusal.Expired
                        Refusal.Idle
                    ]

                equal expect "reached all six closed Refusal reasons" allRefusals tally.Refusals)

    yield
        case
            "the differential fails a perturbed session decision (expiry boundary off-by-one or revocation ignored)"
            (fun expect ->
                // Perturbation 1: off-by-one at exact expiry instant `now = ExpiresAt` (`now > ExpiresAt` instead of `>=`).
                let perturbedExpiryOffByOne (now: int64) (cred: Credential) (record: SessionRecord option) : Decision =
                    match cred, record with
                    | Credential.Session sid, Some r when
                        SessionId.isValidId sid && r.Id = sid && not r.Revoked && now = r.ExpiresAt
                        ->
                        match r.Subject with
                        | None -> Decision.Anonymous r.Id
                        | Some subj when Subject.isValid subj -> Decision.Admitted subj
                        | _ -> Session.decide now cred record
                    | _ -> Session.decide now cred record

                // Perturbation 2: ignores revocation flag when session is still within time limits.
                let perturbedRevocationIgnored
                    (now: int64)
                    (cred: Credential)
                    (record: SessionRecord option)
                    : Decision =
                    match record with
                    | Some r when r.Revoked -> Session.decide now cred (Some { r with Revoked = false })
                    | _ -> Session.decide now cred record

                let failuresExpiry =
                    runDifferentialWith 20261218 perturbedExpiryOffByOne (freshTally ())

                let failuresRevoke =
                    runDifferentialWith 20261218 perturbedRevocationIgnored (freshTally ())

                expect "differential detects expiry boundary off-by-one perturbation" (not failuresExpiry.IsEmpty)
                expect "differential detects revocation-ignored perturbation" (not failuresRevoke.IsEmpty))
]
