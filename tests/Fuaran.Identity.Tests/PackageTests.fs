// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Package boundary and public-surface assertions over the packed `Fuaran.Identity` nupkg (.NET only).
module Fuaran.Identity.Tests.PackageTests

open System.IO
open System.IO.Compression
open System.Xml.Linq
open Microsoft.FSharp.Reflection
open Fuaran.Identity
open Fuaran.Identity.Tests.Check

let private root () : DirectoryInfo =
    match DotNetHost.rootDir.Value with
    | Ok dir -> dir
    | Error why -> failwith why

let private attribute (name: string) (element: XElement) : string =
    match element.Attribute(XName.Get name) with
    | null -> failwithf "<%s> has no '%s' attribute" element.Name.LocalName name
    | attr -> attr.Value

let private buildProperty (propName: string) : string =
    let propsPath = Path.Combine((root ()).FullName, "Directory.Build.props")

    XDocument.Load(propsPath).Descendants(XName.Get propName)
    |> Seq.map _.Value.Trim()
    |> Seq.tryHead
    |> Option.defaultWith (fun () -> failwithf "Directory.Build.props declares no <%s>" propName)

let private version () : string = buildProperty "Version"

let private fsharpCoreVersion () : string = buildProperty "FSharpCoreVersion"

let private nupkg (id: string) : string =
    let path =
        Path.Combine((root ()).FullName, "artifacts", "pack", sprintf "%s.%s.nupkg" id (version ()))

    if not (File.Exists path) then
        failwithf "missing packed nupkg at %s (run pwsh ./run.ps1 so the pack stage runs first)" path

    path

let private nuspec (id: string) : XDocument =
    use zip = ZipFile.OpenRead(nupkg id)
    let entry = zip.Entries |> Seq.find (fun e -> e.FullName = sprintf "%s.nuspec" id)
    use stream = entry.Open()
    XDocument.Load stream

let private dependencies (id: string) : Set<string * string> =
    (nuspec id).Descendants()
    |> Seq.filter (fun e -> e.Name.LocalName = "dependency")
    |> Seq.map (fun e -> attribute "id" e, attribute "version" e)
    |> Set.ofSeq

let cases: Case list = [
    case "Fuaran.Identity depends on FSharp.Core alone at the pinned version and nothing else"
    <| fun expect ->
        let expected = set [ "FSharp.Core", fsharpCoreVersion () ]
        equal expect "Fuaran.Identity nuspec dependencies" expected (dependencies "Fuaran.Identity")

    case "Fuaran.Identity ships lib/net10.0 assembly, README.md, and every source file under fable/"
    <| fun expect ->
        let id = "Fuaran.Identity"
        use zip = ZipFile.OpenRead(nupkg id)
        let entries = zip.Entries |> Seq.map _.FullName |> Set.ofSeq

        expect "ships lib/net10.0/Fuaran.Identity.dll" (entries.Contains "lib/net10.0/Fuaran.Identity.dll")
        expect "ships README.md" (entries.Contains "README.md")

        let fsproj = Path.Combine((root ()).FullName, "src", id, sprintf "%s.fsproj" id)

        let compiled =
            XDocument.Load(fsproj).Descendants(XName.Get "Compile")
            |> Seq.map (attribute "Include")
            |> List.ofSeq

        expect "compiles F# sources" (not compiled.IsEmpty)

        for file in sprintf "%s.fsproj" id :: compiled do
            expect (sprintf "packs fable/%s" file) (entries.Contains(sprintf "fable/%s" file))

    case "artifacts/pack holds Fuaran.Identity.<Version>.nupkg and no unexpected package"
    <| fun expect ->
        let packed =
            Directory.GetFiles(Path.Combine((root ()).FullName, "artifacts", "pack"), "*.nupkg")
            |> Array.map (fun p -> FileInfo(p).Name)
            |> Array.sort
            |> List.ofArray

        equal expect "packed nupkgs" [ sprintf "Fuaran.Identity.%s.nupkg" (version ()) ] packed

    case "closed unions and witness record fields match the specification surface"
    <| fun expect ->
        let unionNames t =
            FSharpType.GetUnionCases(t) |> Array.map _.Name |> List.ofArray

        let recordFields t =
            FSharpType.GetRecordFields(t) |> Array.map _.Name |> List.ofArray

        equal
            expect
            "Refusal closed cases"
            [ "NonePresented"; "Malformed"; "Unknown"; "Revoked"; "Expired"; "Idle" ]
            (unionNames typeof<Refusal>)

        equal expect "Decision closed cases" [ "Admitted"; "Anonymous"; "Refused" ] (unionNames typeof<Decision>)

        equal
            expect
            "Credential closed cases"
            [ "None"; "Session"; "Bearer"; "Malformed" ]
            (unionNames typeof<Credential>)

        equal
            expect
            "SessionMethod closed cases"
            [ "Anonymous"; "Oidc"; "Link"; "Passkey"; "Custom" ]
            (unionNames typeof<SessionMethod>)

        equal expect "PrincipalForm closed cases" [ "Subject"; "Anonymous" ] (unionNames typeof<PrincipalForm>)

        equal
            expect
            "StoreWitness fields"
            [ "Find"; "Put"; "Remove" ]
            (recordFields typeof<StoreWitness<SessionId, SessionRecord>>)

        equal
            expect
            "SessionRecord fields"
            [
                "Id"
                "Subject"
                "Method"
                "IssuedAt"
                "ExpiresAt"
                "LastUsedAt"
                "IdleLimit"
                "Revoked"
                "Replaced"
            ]
            (recordFields typeof<SessionRecord>)
]
