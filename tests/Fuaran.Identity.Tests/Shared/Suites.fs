// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Shared suite registry compiled into both the .NET Expecto runner and the Fable Node runner.
module Fuaran.Identity.Tests.Suites

open Fuaran.Identity.Tests.Check
open Fuaran.Identity.Tests.CorpusTests

let shared (host: CorpusHost) : (string * Case list) list = [
    "Corpus", CorpusTests.cases host
    "Session", SessionTests.cases
    "Proofs.Oracle", SessionDifferential.cases host
]
