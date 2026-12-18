// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Expecto test runner on .NET: executes the shared corpus, session, and oracle-differential suites plus package,
/// concurrency, and claims-ladder suites. Supports `--filter <family>` for the proof leg's host step, refusing a filter
/// that selects zero tests.
module Fuaran.Identity.Tests.Program

open Expecto
open Fuaran.Identity.Tests.Check

let private ofCases (label: string) (cases: Case list) =
    testList label [
        for c in cases ->
            testCaseAsync
                c.Name
                (async {
                    let! failures = c.Run()

                    match failures with
                    | [] -> ()
                    | _ -> failtestf "%s" (String.concat "\n" failures)
                })
    ]

let private tests =
    let host = DotNetHost.host ()

    testList "Fuaran.Identity" [
        for (label, cases) in Suites.shared host do
            yield ofCases label cases
        yield ofCases "Package" PackageTests.cases
        yield ofCases "Concurrency" ConcurrencyTests.cases
        yield ofCases "Proofs.Ladder" Ladder.cases
    ]

[<EntryPoint>]
let main argv =
    match List.ofArray argv with
    | "--filter" :: hint :: rest ->
        let selected =
            Test.filter "." (fun parts -> (String.concat "." parts).Contains hint) tests

        let count = Test.toTestCodeList selected |> Seq.length

        if count = 0 then
            eprintfn "the filter %A selects no test; a host step that runs nothing cannot pass" hint
            2
        else
            printfn "filter %A selects %d test(s)" hint count
            runTestsWithCLIArgs [] (Array.ofList rest) selected
    | _ -> runTestsWithCLIArgs [] argv tests
