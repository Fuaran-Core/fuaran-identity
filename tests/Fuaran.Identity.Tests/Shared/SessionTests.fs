// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Host-neutral unit and algebraic law tests for record acts, extreme clock values, token bounds, and the store seam.
module Fuaran.Identity.Tests.SessionTests

open Fuaran.Identity
open Fuaran.Identity.Tests.Check

let private alice = {
    Issuer = "https://idp.example.test"
    Id = "alice"
}

let cases: Case list = [
    case "SessionRecord.issue and recordUse update LastUsedAt alone and keep open streams alive only up to ExpiresAt"
    <| fun expect ->
        let sid = SessionId "sess-live-01"

        let r0 =
            SessionRecord.issue sid (Some alice) SessionMethod.Oidc 3_601_000L 600_000L 1_000L

        equal expect "initial IssuedAt" 1_000L r0.IssuedAt
        equal expect "initial LastUsedAt" 1_000L r0.LastUsedAt
        equal expect "initial ExpiresAt" 3_601_000L r0.ExpiresAt
        equal expect "initial Revoked" false r0.Revoked
        equal expect "initial Replaced" None r0.Replaced

        // Simulate periodic open-connection use every 9 minutes (540_000 ms) up to 54 minutes (3_241_000 ms).
        let mutable current = r0

        for step in 1..6 do
            let tick = 1_000L + int64 step * 540_000L
            current <- SessionRecord.recordUse tick current

            equal
                expect
                (sprintf "step %d admitted" step)
                (Decision.Admitted alice)
                (Session.decide tick (Credential.Session sid) (Some current))

            equal expect (sprintf "step %d ExpiresAt unchanged" step) r0.ExpiresAt current.ExpiresAt
            equal expect (sprintf "step %d IssuedAt unchanged" step) r0.IssuedAt current.IssuedAt
            equal expect (sprintf "step %d Id unchanged" step) r0.Id current.Id
            equal expect (sprintf "step %d Subject unchanged" step) r0.Subject current.Subject
            equal expect (sprintf "step %d Method unchanged" step) r0.Method current.Method
            equal expect (sprintf "step %d IdleLimit unchanged" step) r0.IdleLimit current.IdleLimit
            equal expect (sprintf "step %d Revoked unchanged" step) r0.Revoked current.Revoked
            equal expect (sprintf "step %d Replaced unchanged" step) r0.Replaced current.Replaced

        // Even after recording use one tick before absolute expiry, reaching ExpiresAt ends the session permanently.
        let rNearEnd = SessionRecord.recordUse 3_600_999L current

        equal
            expect
            "admitted at ExpiresAt - 1"
            (Decision.Admitted alice)
            (Session.decide 3_600_999L (Credential.Session sid) (Some rNearEnd))

        equal
            expect
            "refused Expired at ExpiresAt"
            (Decision.Refused Refusal.Expired)
            (Session.decide 3_601_000L (Credential.Session sid) (Some rNearEnd))

        let rUsedAfterExpiry = SessionRecord.recordUse 3_601_500L rNearEnd

        equal
            expect
            "refused Expired at every later clock reading even if recordUse was called"
            (Decision.Refused Refusal.Expired)
            (Session.decide 3_601_500L (Credential.Session sid) (Some rUsedAfterExpiry))

    case "SessionRecord.replace mints a fresh id for the same browser, recording the replaced session id"
    <| fun expect ->
        let anonId = SessionId "anon-start-01"
        let signedId = SessionId "sess-signed-02"
        let anon = SessionRecord.issueAnonymous anonId 2_000L 500L 100L

        equal
            expect
            "anonymous decision"
            (Decision.Anonymous anonId)
            (Session.decide 250L (Credential.Session anonId) (Some anon))

        let signed =
            SessionRecord.replace signedId (Some alice) SessionMethod.Oidc 10_400L 1_000L 400L anon

        equal expect "new record Id" signedId signed.Id
        equal expect "new record Replaced" (Some anonId) signed.Replaced
        equal expect "new record Subject" (Some alice) signed.Subject
        equal expect "new record Method" SessionMethod.Oidc signed.Method
        equal expect "new record IssuedAt" 400L signed.IssuedAt
        equal expect "new record LastUsedAt" 400L signed.LastUsedAt
        equal expect "new record ExpiresAt" 10_400L signed.ExpiresAt
        equal expect "new record Revoked" false signed.Revoked

        equal
            expect
            "new record admitted"
            (Decision.Admitted alice)
            (Session.decide 400L (Credential.Session signedId) (Some signed))

        equal
            expect
            "presenting old id against replacement record refuses Unknown"
            (Decision.Refused Refusal.Unknown)
            (Session.decide 400L (Credential.Session anonId) (Some signed))

    case "SessionRecord.revoke wins at every clock reading, past, active, idle, or expired"
    <| fun expect ->
        let sid = SessionId "sess-rev-law"

        let active =
            SessionRecord.issue sid (Some alice) SessionMethod.Passkey 5_000L 500L 1_000L

        let revoked = SessionRecord.revoke 1_200L active
        expect "revoked flag set" revoked.Revoked

        for clock in
            [
                System.Int64.MinValue
                -1_000L
                0L
                1_000L
                1_200L
                2_000L
                5_000L
                99_999L
                System.Int64.MaxValue
            ] do
            equal
                expect
                (sprintf "revoked at clock %d" clock)
                (Decision.Refused Refusal.Revoked)
                (Session.decide clock (Credential.Session sid) (Some revoked))

    case "extreme 64-bit signed clock readings never overflow or wrap idle arithmetic"
    <| fun expect ->
        let sid = SessionId "sess-int64-bounds"
        let nearMax = System.Int64.MaxValue - 10L

        let rNearMax =
            SessionRecord.issue sid (Some alice) SessionMethod.Oidc System.Int64.MaxValue 100L nearMax

        equal
            expect
            "admitted when LastUsedAt + IdleLimit would overflow int64 and now < ExpiresAt"
            (Decision.Admitted alice)
            (Session.decide (System.Int64.MaxValue - 1L) (Credential.Session sid) (Some rNearMax))

        equal
            expect
            "expired at Int64.MaxValue when ExpiresAt == Int64.MaxValue"
            (Decision.Refused Refusal.Expired)
            (Session.decide System.Int64.MaxValue (Credential.Session sid) (Some rNearMax))

        let rMin =
            SessionRecord.issue sid None SessionMethod.Anonymous 0L 50L System.Int64.MinValue

        equal
            expect
            "idle when LastUsedAt is Int64.MinValue and now is -1"
            (Decision.Refused Refusal.Idle)
            (Session.decide -1L (Credential.Session sid) (Some rMin))

    case "SessionId, FlowId, Subject, and Bearer token syntax enforce exact length and character bounds"
    <| fun expect ->
        let maxToken = String.replicate SessionId.MaxLength "a"
        let overToken = String.replicate (SessionId.MaxLength + 1) "a"
        expect "SessionId accepts 256 unreserved chars" (SessionId.isValid maxToken)
        expect "SessionId rejects 257 chars" (not (SessionId.isValid overToken))
        expect "FlowId accepts 256 unreserved chars" (FlowId.isValid maxToken)
        expect "FlowId rejects 257 chars" (not (FlowId.isValid overToken))

        equal
            expect
            "FlowId.tryCreate round-trip"
            (Some maxToken)
            (FlowId.tryCreate maxToken |> Option.map FlowId.value)

        equal expect "Subject.tryCreate rejects empty issuer" None (Subject.tryCreate "" "alice")
        equal expect "Subject.tryCreate rejects empty id" None (Subject.tryCreate "stub" "")

        let maxBearer = String.replicate Credential.MaxBearerLength "x"
        let overBearer = String.replicate (Credential.MaxBearerLength + 1) "x"
        expect "Bearer accepts 4096 visible ASCII chars" (Credential.isValidBearerToken maxBearer)
        expect "Bearer rejects 4097 chars" (not (Credential.isValidBearerToken overBearer))
        expect "Bearer rejects DEL (0x7F)" (not (Credential.isValidBearerToken (string (char 0x7F))))

    caseAsync "MemoryStore supports independent session and pending-flow tables behind the same StoreWitness shape"
    <| fun expect -> async {
        let store = MemoryStore.createIdentity<string * int64> ()
        let s1 = SessionId "s-mem-1"
        let s2 = SessionId "s-mem-2"
        let r1 = SessionRecord.issueAnonymous s1 5_000L 600L 1_000L
        let r2 = SessionRecord.issue s2 (Some alice) SessionMethod.Link 8_000L 900L 2_000L

        let! beforePut = SessionStore.find s1 store.Sessions
        equal expect "absent session before put" None beforePut

        do! SessionStore.put r1 store.Sessions
        do! SessionStore.put r2 store.Sessions

        let! got1 = SessionStore.find s1 store.Sessions
        let! got2 = SessionStore.find s2 store.Sessions
        equal expect "found s1" (Some r1) got1
        equal expect "found s2" (Some r2) got2

        let r1Used = SessionRecord.recordUse 1_250L r1
        do! SessionStore.put r1Used store.Sessions
        let! got1Used = SessionStore.find s1 store.Sessions
        equal expect "overwritten s1 reflects recordUse" (Some r1Used) got1Used

        // Exercise pending-flow store behind the identical StoreWitness shape.
        let flowId = FlowId "flow-state-01"
        let! flowBefore = store.Flows.Find flowId
        equal expect "absent flow before put" None flowBefore
        do! store.Flows.Put flowId ("nonce-abc", 1_500L)
        let! flowAfter = store.Flows.Find flowId
        equal expect "found pending flow state" (Some("nonce-abc", 1_500L)) flowAfter

        // Remove s1 and flowId; s2 remains untouched, and repeating remove is idempotent.
        do! SessionStore.remove s1 store.Sessions
        do! SessionStore.remove s1 store.Sessions
        do! store.Flows.Remove flowId

        let! got1Removed = SessionStore.find s1 store.Sessions
        let! got2StillThere = SessionStore.find s2 store.Sessions
        let! flowRemoved = store.Flows.Find flowId
        equal expect "s1 removed" None got1Removed
        equal expect "s2 untouched" (Some r2) got2StillThere
        equal expect "flow removed" None flowRemoved
    }
]
