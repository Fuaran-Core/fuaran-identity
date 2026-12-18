// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Test family `Proofs.Ladder`: verifies that `proofs.json` at the repository root agrees with this tree. Every
/// `proved` row names a theorem and supporting declarations that exist as top-level declarations of a model on the
/// proof leg's roster (`proofs/modules.json`), every checked model on the roster has a `proved` row, and every `Lemma`
/// in that model is named by a `proved` row; every `tested` row names a known test family and cases present in that
/// family; every `assumed` row states its assumption, class, and closure; every `policy` row names an existing
/// document; every row carries a non-empty statement and boundary; and every referenced file exists. Beside each rule
/// sits a go-red mutation case proving the check fails when violated. .NET only.
module Fuaran.Identity.Tests.Ladder

open System
open System.IO
open System.Text.Json
open System.Text.RegularExpressions
open Fuaran.Identity.Tests.Check

let private repoRoot () : string =
    match DotNetHost.rootDir.Value with
    | Ok dir -> dir.FullName
    | Error why -> failwith why

let private levels = set [ "proved"; "tested"; "assumed"; "policy" ]

let private classes =
    set [
        "domain-obligation"
        "model-bridge"
        "premise"
        "host-premise"
        "witness-obligation"
    ]

let private textOf (e: JsonElement) : string =
    if e.ValueKind = JsonValueKind.String then
        e.GetString() |> Option.ofObj |> Option.defaultValue ""
    else
        ""

let private str (e: JsonElement) (name: string) : string option =
    match e.TryGetProperty name with
    | true, v when v.ValueKind = JsonValueKind.String -> Some(textOf v)
    | _ -> None

let private strings (e: JsonElement) (name: string) : string list =
    match e.TryGetProperty name with
    | true, v when v.ValueKind = JsonValueKind.Array -> [ for x in v.EnumerateArray() -> textOf x ]
    | _ -> []

let private agreesName = "Proofs.Ladder: proofs.json agrees with this tree"

let private goRedNames: string list =
    [
        "a theorem that is not declared"
        "a lemma no row names"
        "a level outside the closed set"
        "a case the family does not hold"
        "a family this tree does not hold"
        "a model off the roster"
        "an assumption with no class"
        "a document that does not exist"
        "an empty boundary"
    ]
    |> List.map (sprintf "Proofs.Ladder go-red: %s is refused")

let private casesOf (family: string) : string list option =
    match family with
    | "Proofs.Oracle" -> Some SessionDifferential.caseNames
    | "Proofs.Ladder" -> Some(agreesName :: goRedNames)
    | _ -> None

let private lemmasOf (modelText: string) : string list = [
    for m in Regex.Matches(modelText, @"(?ms)^let (?:rec )?(\w+)\b[^=]*?:\s*Lemma\b") -> m.Groups.[1].Value
]

/// Check `ladderText` against the repository tree at `root`, returning any failure messages.
let check (root: string) (ladderText: string) : string list =
    let failures = ResizeArray<string>()
    let fail (s: string) = failures.Add s

    let exists (relative: string) =
        File.Exists(Path.Combine(root, relative.Replace('/', Path.DirectorySeparatorChar)))

    let roster =
        use doc =
            JsonDocument.Parse(File.ReadAllText(Path.Combine(root, "proofs", "modules.json")))

        [
            for m in doc.RootElement.GetProperty("modules").EnumerateArray() ->
                textOf (m.GetProperty "module"), textOf (m.GetProperty "kind")
        ]

    use doc = JsonDocument.Parse ladderText
    let ladder = doc.RootElement

    if str ladder "kind" <> Some "proofs" then
        fail "the ladder's kind is not \"proofs\""

    if (str ladder "subject" |> Option.defaultValue "") = "" then
        fail "the ladder names no subject"

    let claims =
        match ladder.TryGetProperty "claims" with
        | true, c when c.ValueKind = JsonValueKind.Array -> [ for x in c.EnumerateArray() -> x ]
        | _ ->
            fail "the ladder has no claims array"
            []

    for duplicate in
        claims
        |> List.choose (fun c -> str c "id")
        |> List.countBy id
        |> List.filter (fun (_, n) -> n > 1)
        |> List.map fst do
        fail (sprintf "row id %s is not unique" duplicate)

    let named = ResizeArray<string * string>()

    for c in claims do
        let id = str c "id" |> Option.defaultValue "<no id>"
        let level = str c "level" |> Option.defaultValue ""

        if not (levels.Contains level) then
            fail (sprintf "%s: level %A is not one of proved | tested | assumed | policy" id level)

        for fieldName in [ "statement"; "boundary" ] do
            if (str c fieldName |> Option.defaultValue "").Trim() = "" then
                fail (sprintf "%s: %s is empty" id fieldName)

        match c.TryGetProperty "evidence" with
        | false, _ -> fail (sprintf "%s: no evidence" id)
        | true, ev ->
            match level with
            | "proved" ->
                let model = str ev "model" |> Option.defaultValue ""

                if not (model.StartsWith "proofs/" && model.EndsWith ".fst" && exists model) then
                    fail (sprintf "%s: model %A is not a model under proofs/" id model)
                else
                    let moduleName = model.Substring(7, model.Length - 11)

                    if not (roster |> List.exists (fun (m, _) -> m = moduleName)) then
                        fail (sprintf "%s: model %s is not on the roster (proofs/modules.json)" id moduleName)

                    let text =
                        File.ReadAllText(Path.Combine(root, model.Replace('/', Path.DirectorySeparatorChar)))

                    for name in (str ev "theorem" |> Option.toList) @ strings ev "supporting" do
                        named.Add(moduleName, name)

                        if not (Regex.IsMatch(text, sprintf "(?m)^(let rec |let |val )%s\\b" (Regex.Escape name))) then
                            fail (sprintf "%s: %s is not a top-level declaration of %s" id name model)

                    if str ev "theorem" = None then
                        fail (sprintf "%s: a proved row names no theorem" id)

                match str ev "prover" with
                | Some prover when not (exists prover) -> fail (sprintf "%s: prover %A does not exist" id prover)
                | _ -> ()
            | "tested" ->
                let family = str ev "family" |> Option.defaultValue ""

                match casesOf family with
                | None -> fail (sprintf "%s: family %A is not one this tree holds" id family)
                | Some known ->
                    let rowCases = strings ev "cases"

                    if rowCases.IsEmpty then
                        fail (sprintf "%s: a tested row names no cases" id)

                    for rowCase in rowCases do
                        if not (List.contains rowCase known) then
                            fail (sprintf "%s: case %A is not in family %s" id rowCase family)

                for fieldName in [ "host"; "model"; "artifact" ] do
                    match str ev fieldName with
                    | Some path when not (exists path) -> fail (sprintf "%s: %s %A does not exist" id fieldName path)
                    | _ -> ()
            | "assumed" ->
                if (str ev "assumption" |> Option.defaultValue "").Trim() = "" then
                    fail (sprintf "%s: an assumed row states no assumption" id)

                if not (classes.Contains(str c "class" |> Option.defaultValue "")) then
                    fail (sprintf "%s: an assumed row's class is not one of the closed set" id)

                if (str c "closes" |> Option.defaultValue "").Trim() = "" then
                    fail (sprintf "%s: an assumed row does not say what closes it" id)
            | "policy" ->
                match str ev "document" with
                | Some d when exists d -> ()
                | d -> fail (sprintf "%s: document %A does not exist" id d)
            | _ -> ()

    for m, kind in roster do
        if kind = "extracted" || kind = "proofOnly" then
            let mine =
                named |> Seq.filter (fun (model, _) -> model = m) |> Seq.map snd |> Set.ofSeq

            if mine.IsEmpty then
                fail (sprintf "model %s is on the roster and has no proved row" m)

            for lemma in lemmasOf (File.ReadAllText(Path.Combine(root, "proofs", m + ".fst"))) do
                if not (mine.Contains lemma) then
                    fail (sprintf "lemma %s of model %s is named by no proved row" lemma m)

    List.ofSeq failures

let private ladderText =
    lazy (File.ReadAllText(Path.Combine(repoRoot (), "proofs.json")))

let private goesRed (what: string) (mutate: string -> string) =
    case (sprintf "Proofs.Ladder go-red: %s is refused" what) (fun expect ->
        let mutated = mutate ladderText.Value
        expect "the mutation took" (mutated <> ladderText.Value)
        expect "the checker refuses it" (not (check (repoRoot ()) mutated).IsEmpty))

let cases: Case list = [
    case agreesName (fun expect ->
        for failure in check (repoRoot ()) ladderText.Value do
            expect failure false)
    goesRed "a theorem that is not declared" (fun t ->
        t.Replace("\"theorem\": \"identity_no_credential\"", "\"theorem\": \"identity_undeclared_theorem\""))
    goesRed "a lemma no row names" (fun t -> t.Replace("\"subject_format_injective\"", "\"format_subject\""))
    goesRed "a level outside the closed set" (fun t -> t.Replace("\"level\": \"policy\"", "\"level\": \"guessed\""))
    goesRed "a case the family does not hold" (fun t ->
        t.Replace(
            "the differential fails a perturbed session decision (expiry boundary off-by-one or revocation ignored)",
            "a differential case nobody wrote"
        ))
    goesRed "a family this tree does not hold" (fun t ->
        t.Replace("\"family\": \"Proofs.Oracle\"", "\"family\": \"Proofs.Missing\""))
    goesRed "a model off the roster" (fun t ->
        t.Replace("\"model\": \"proofs/SessionModel.fst\"", "\"model\": \"proofs/check.ps1\""))
    goesRed "an assumption with no class" (fun t -> t.Replace("\"class\": \"premise\"", "\"class\": \"hope\""))
    goesRed "a document that does not exist" (fun t ->
        t.Replace("\"document\": \"DECISIONS.md\"", "\"document\": \"DECIDED.md\""))
    goesRed "an empty boundary" (fun t ->
        Regex.Replace(t, "\"boundary\": \"[^\"]+\"", "\"boundary\": \"\"", RegexOptions.None, TimeSpan.FromSeconds 5.0))
]
