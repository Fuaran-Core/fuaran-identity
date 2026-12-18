// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Expecto test runner on .NET: executes the shared corpus and session suites plus package and concurrency suites.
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
    ]

[<EntryPoint>]
let main argv = runTestsWithCLIArgs [] argv tests
