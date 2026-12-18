// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Corpus filesystem host for the Fable test runner under Node.
module Fuaran.Identity.Tests.NodeHost

open Fable.Core
open Fuaran.Identity.Tests.CorpusTests

[<Import("readFileSync", "fs")>]
let private readFileSync (_path: string) : obj = jsNative

[<Import("existsSync", "fs")>]
let private exists (_path: string) : bool = jsNative

[<Import("resolve", "path")>]
let private resolve (_path: string) : string = jsNative

[<Emit("new Uint8Array($0)")>]
let private asBytes (_buffer: obj) : byte[] = jsNative

[<Emit("process.cwd()")>]
let private cwd () : string = jsNative

[<Emit("(() => { try { return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode($0); } catch { return undefined; } })()")>]
let private decodeUtf8 (_bytes: byte[]) : string option = jsNative

let private absolute (path: string) : string =
    (resolve path).Replace(string (char 92), "/")

let rec private findRoot (dir: string) : string option =
    if exists (dir + "/Fuaran.Identity.slnx") then
        Some dir
    else
        let parent = absolute (dir + "/..")
        if parent = dir then None else findRoot parent

let host: CorpusHost = {
    RootDir =
        match findRoot (absolute (cwd ())) with
        | Some dir -> Ok dir
        | None -> Error "no Fuaran.Identity.slnx found above process.cwd()"
    ReadUtf8 =
        fun path ->
            let bytes = asBytes (readFileSync path)

            match decodeUtf8 bytes with
            | Some text -> text
            | None -> failwithf "file %s is not valid UTF-8" path
}
