// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Fable oracle runner executed under Node by the proof leg: exercises the extracted `SessionModel` directly with zero
/// production dependency (enforced by the proof leg's oracle-independence guard).
module FableOracleMain

let private expect (what: string) (holds: bool) =
    if not holds then
        failwithf "the extracted SessionModel oracle disagreed under Fable: %s" what

let private ofText (s: string) : bigint list = [ for i in 0 .. s.Length - 1 -> bigint (int s.[i]) ]

let private toText (cs: bigint list) : string =
    System.String([| for c in cs -> char (int c) |])

let private sid = ofText "sess-01"
let private anonId = ofText "anon_visitor.01~a"

let private alice: SessionModel.subject = {
    s_issuer = ofText "stub"
    s_id = ofText "alice"
}

expect "valid Subject formats to 4:stubalice" (toText (SessionModel.format_subject alice) = "4:stubalice")

expect
    "formatted Subject parses back to alice"
    (SessionModel.try_parse_subject (SessionModel.format_subject alice) = SessionModel.OSome alice)

expect
    "anonymous session formats to anon:anon_visitor.01~a"
    (toText (SessionModel.format_anonymous anonId) = "anon:anon_visitor.01~a")

expect
    "formatted anonymous session parses back"
    (SessionModel.try_parse_anonymous (SessionModel.format_anonymous anonId) = SessionModel.OSome anonId)

expect
    "subject with issuer 'anon' never collides with anonymous session form"
    (let s: SessionModel.subject = {
        s_issuer = ofText "anon"
        s_id = ofText ":s1"
     } in

     SessionModel.format_subject s <> SessionModel.format_anonymous (ofText "s1"))

let private rec0 =
    SessionModel.issue sid (SessionModel.OSome alice) SessionModel.MOidc 4600I 600I 1000I

expect
    "no credential refuses as NonePresented"
    (SessionModel.decide 1000I SessionModel.CNone (SessionModel.OSome rec0) = SessionModel.DRefused
        SessionModel.RNonePresented)

expect
    "active session admits alice"
    (SessionModel.decide 1200I (SessionModel.CSession sid) (SessionModel.OSome rec0) = SessionModel.DAdmitted alice)

expect
    "idle boundary refuses as Idle"
    (SessionModel.decide 1600I (SessionModel.CSession sid) (SessionModel.OSome rec0) = SessionModel.DRefused
        SessionModel.RIdle)

let private used = SessionModel.record_use 4500I rec0

expect "record_use leaves sr_expires_at unchanged" (used.sr_expires_at = rec0.sr_expires_at)

expect
    "absolute expiry boundary refuses as Expired even after recent record_use"
    (SessionModel.decide 4600I (SessionModel.CSession sid) (SessionModel.OSome used) = SessionModel.DRefused
        SessionModel.RExpired)

let private revoked = SessionModel.revoke 1100I rec0

expect
    "revocation wins over valid limits and over expiry"
    (SessionModel.decide 1200I (SessionModel.CSession sid) (SessionModel.OSome revoked) = SessionModel.DRefused
        SessionModel.RRevoked
     && SessionModel.decide 9000I (SessionModel.CSession sid) (SessionModel.OSome revoked) = SessionModel.DRefused
         SessionModel.RRevoked)

let private anonRec = SessionModel.issue_anonymous anonId 4600I 600I 1000I

expect
    "active anonymous session yields DAnonymous"
    (SessionModel.decide 1200I (SessionModel.CSession anonId) (SessionModel.OSome anonRec) = SessionModel.DAnonymous
        anonId)

printfn "fable oracle: green"
