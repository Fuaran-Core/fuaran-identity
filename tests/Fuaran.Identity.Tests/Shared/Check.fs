// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Host-neutral test case representation shared between Expecto on .NET and the Fable runner on Node.
module Fuaran.Identity.Tests.Check

/// A named test case returning any recorded failure messages in order.
type Case = {
    Name: string
    Run: unit -> Async<string list>
}

/// Build an asynchronous test case handed `expect what holds`.
let caseAsync (name: string) (body: (string -> bool -> unit) -> Async<unit>) : Case = {
    Name = name
    Run =
        fun () -> async {
            let failures = ResizeArray<string>()

            try
                do!
                    body (fun what holds ->
                        if not holds then
                            failures.Add what)
            with ex ->
                failures.Add(sprintf "raised: %s" ex.Message)

            return List.ofSeq failures
        }
}

/// Build a synchronous test case handed `expect what holds`.
let case (name: string) (body: (string -> bool -> unit) -> unit) : Case =
    caseAsync name (fun expect -> async { body expect })

/// Assert equality, formatting expected and actual values on mismatch.
let equal (expect: string -> bool -> unit) (what: string) (expected: 'T) (actual: 'T) : unit =
    expect (sprintf "%s: expected %A, got %A" what expected actual) (expected = actual)

/// Run a labelled list of cases sequentially, printing per-case outcomes and returning the failure count.
let runAll (label: string) (cases: Case list) : Async<int> = async {
    let mutable failed = 0

    for c in cases do
        let! failures = c.Run()

        match failures with
        | [] -> printfn "PASS %s: %s" label c.Name
        | _ ->
            failed <- failed + 1
            printfn "FAIL %s: %s" label c.Name

            for f in failures do
                printfn "     %s" f

    printfn "%s: %d case(s), %d failed" label (List.length cases) failed
    return failed
}
