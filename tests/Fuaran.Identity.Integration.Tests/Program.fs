// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Expecto entry point for the `Fuaran.Identity` transport and remote-MVU integration suite.
module Fuaran.Identity.Integration.Tests.Program

open Expecto

[<EntryPoint>]
let main argv =
    runTestsWithCLIArgs [] argv IntegrationTests.tests
