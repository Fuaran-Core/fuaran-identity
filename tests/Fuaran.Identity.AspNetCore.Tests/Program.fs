// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Expecto entry point for the `Fuaran.Identity.AspNetCore` in-memory TestServer suite.
module Fuaran.Identity.AspNetCore.Tests.Program

open Expecto

[<EntryPoint>]
let main argv =
    runTestsWithCLIArgs [] argv AdapterTests.tests
