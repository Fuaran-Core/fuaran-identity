// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Multi-threaded concurrency check over `MemoryStore` on .NET.
module Fuaran.Identity.Tests.ConcurrencyTests

open Fuaran.Identity
open Fuaran.Identity.Tests.Check

let cases: Case list = [
    caseAsync "MemoryStore handles concurrent Put, Find, and Remove operations across parallel workers safely"
    <| fun expect -> async {
        let store = MemoryStore.createSessions ()
        let count = 64

        let workers =
            [ 1..count ]
            |> List.map (fun idx -> async {
                let id = SessionId(sprintf "concurrent-sess-%03d" idx)

                let subject = {
                    Issuer = "stub"
                    Id = sprintf "user-%03d" idx
                }

                let issued =
                    SessionRecord.issue id (Some subject) SessionMethod.Oidc 50_000L 5_000L 1_000L

                do! SessionStore.put issued store
                let used = SessionRecord.recordUse (1_000L + int64 idx) issued
                do! SessionStore.put used store

                if idx % 2 = 0 then
                    do! SessionStore.remove id store
            })

        let! _ = Async.Parallel(workers, maxDegreeOfParallelism = 8)

        for idx in 1..count do
            let id = SessionId(sprintf "concurrent-sess-%03d" idx)
            let! found = SessionStore.find id store

            if idx % 2 = 0 then
                equal expect (sprintf "even session %d removed" idx) None found
            else
                equal
                    expect
                    (sprintf "odd session %d retained with updated LastUsedAt" idx)
                    (Some(1_000L + int64 idx))
                    (found |> Option.map _.LastUsedAt)
    }
]
