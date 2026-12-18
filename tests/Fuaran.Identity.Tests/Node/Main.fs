// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Node runner executing the shared corpus and session suites under Fable. Exit code starts at 1 and flips to 0 only
/// when every case ran and zero cases failed.
module Fuaran.Identity.Tests.NodeMain

open Fable.Core
open Fuaran.Identity.Tests.Check

[<Emit("process.exitCode = $0")>]
let private exitWith (_code: int) : unit = jsNative

exitWith 1

let private all = async {
    let mutable failed = 0
    let mutable count = 0

    for (label, cases) in Suites.shared NodeHost.host do
        let! f = runAll label cases
        failed <- failed + f
        count <- count + List.length cases

    return count, failed
}

Async.StartWithContinuations(
    all,
    (fun (count, failed) ->
        if failed > 0 then
            printfn "fable: %d of %d case(s) failed" failed count
        elif count = 0 then
            printfn "fable: no case ran"
        else
            printfn "fable: every shared case passed (%d)" count
            exitWith 0),
    (fun ex -> printfn "fable: the run raised %s" ex.Message),
    (fun _ -> printfn "fable: the run was cancelled")
)
