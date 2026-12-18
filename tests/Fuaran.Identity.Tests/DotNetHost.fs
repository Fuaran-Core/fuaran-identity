// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Corpus filesystem host for the .NET test runner.
module Fuaran.Identity.Tests.DotNetHost

open System
open System.IO
open System.Text
open Fuaran.Identity.Tests.CorpusTests

let rec private findRoot (dir: DirectoryInfo) : DirectoryInfo option =
    if File.Exists(Path.Combine(dir.FullName, "Fuaran.Identity.slnx")) then
        Some dir
    else
        match dir.Parent with
        | null -> None
        | parent -> findRoot parent

let internal rootDir =
    lazy
        (match findRoot (DirectoryInfo AppContext.BaseDirectory) with
         | Some dir -> Ok dir
         | None -> Error "no Fuaran.Identity.slnx found above AppContext.BaseDirectory")

let private strictUtf8 = UTF8Encoding(false, true)

let host () : CorpusHost = {
    RootDir =
        rootDir.Value
        |> Result.map (fun d -> d.FullName.Replace(Path.DirectorySeparatorChar, '/'))
    ReadUtf8 =
        fun path ->
            let bytes = File.ReadAllBytes path
            strictUtf8.GetString bytes
}
