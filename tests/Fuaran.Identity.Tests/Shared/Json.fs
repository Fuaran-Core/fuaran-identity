// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// Minimal, host-neutral JSON parser for reading the verdict corpus identically on .NET and Fable/Node with exact
/// 64-bit signed integer precision and zero external dependencies.
module Fuaran.Identity.Tests.Json

type JVal =
    | JNull
    | JBool of bool
    | JInt of int64
    | JStr of string
    | JArr of JVal list
    | JObj of (string * JVal) list

let private isWs (c: char) : bool =
    c = ' ' || c = '\t' || c = '\n' || c = '\r'

let private hexVal (c: char) : int =
    if c >= '0' && c <= '9' then int c - int '0'
    elif c >= 'a' && c <= 'f' then 10 + int c - int 'a'
    elif c >= 'A' && c <= 'F' then 10 + int c - int 'A'
    else failwithf "invalid hex digit '%c' in JSON escape" c

let parse (text: string) : JVal =
    let len = text.Length
    let mutable pos = 0

    let skipWs () =
        while pos < len && isWs text.[pos] do
            pos <- pos + 1

    let expectChar (ch: char) =
        if pos >= len || text.[pos] <> ch then
            failwithf "expected '%c' at offset %d" ch pos

        pos <- pos + 1

    let expectWord (word: string) =
        let wlen = word.Length

        if pos + wlen > len || text.Substring(pos, wlen) <> word then
            failwithf "expected '%s' at offset %d" word pos

        pos <- pos + wlen

    let parseString () : string =
        expectChar '"'
        let sb = System.Text.StringBuilder()
        let mutable closed = false

        while pos < len && not closed do
            let c = text.[pos]
            pos <- pos + 1

            if c = '"' then
                closed <- true
            elif c = '\\' then
                if pos >= len then
                    failwith "unterminated escape in JSON string"

                let esc = text.[pos]
                pos <- pos + 1

                match esc with
                | '"' -> sb.Append '"' |> ignore
                | '\\' -> sb.Append '\\' |> ignore
                | '/' -> sb.Append '/' |> ignore
                | 'b' -> sb.Append '\b' |> ignore
                | 'f' -> sb.Append '\f' |> ignore
                | 'n' -> sb.Append '\n' |> ignore
                | 'r' -> sb.Append '\r' |> ignore
                | 't' -> sb.Append '\t' |> ignore
                | 'u' ->
                    if pos + 4 > len then
                        failwith "truncated unicode escape in JSON string"

                    let code =
                        (hexVal text.[pos] <<< 12)
                        ||| (hexVal text.[pos + 1] <<< 8)
                        ||| (hexVal text.[pos + 2] <<< 4)
                        ||| hexVal text.[pos + 3]

                    pos <- pos + 4
                    sb.Append(char code) |> ignore
                | other -> failwithf "unsupported JSON escape '\\%c'" other
            else
                sb.Append c |> ignore

        if not closed then
            failwith "unterminated JSON string"

        sb.ToString()

    let parseInt () : JVal =
        let start = pos

        if pos < len && text.[pos] = '-' then
            pos <- pos + 1

        if pos >= len || text.[pos] < '0' || text.[pos] > '9' then
            failwithf "expected digit at offset %d" pos

        while pos < len && text.[pos] >= '0' && text.[pos] <= '9' do
            pos <- pos + 1

        let slice = text.Substring(start, pos - start)

        match System.Int64.TryParse slice with
        | true, v -> JInt v
        | false, _ -> failwithf "invalid 64-bit integer '%s' in JSON" slice

    let rec parseValue () : JVal =
        skipWs ()

        if pos >= len then
            failwith "unexpected end of JSON input"

        match text.[pos] with
        | 'n' ->
            expectWord "null"
            JNull
        | 't' ->
            expectWord "true"
            JBool true
        | 'f' ->
            expectWord "false"
            JBool false
        | '"' -> JStr(parseString ())
        | '[' ->
            pos <- pos + 1
            skipWs ()

            if pos < len && text.[pos] = ']' then
                pos <- pos + 1
                JArr []
            else
                let items = ResizeArray<JVal>()
                let mutable more = true

                while more do
                    items.Add(parseValue ())
                    skipWs ()

                    if pos < len && text.[pos] = ',' then
                        pos <- pos + 1
                    else
                        more <- false

                expectChar ']'
                JArr(List.ofSeq items)
        | '{' ->
            pos <- pos + 1
            skipWs ()

            if pos < len && text.[pos] = '}' then
                pos <- pos + 1
                JObj []
            else
                let fields = ResizeArray<string * JVal>()
                let mutable more = true

                while more do
                    skipWs ()
                    let key = parseString ()
                    skipWs ()
                    expectChar ':'
                    let value = parseValue ()
                    fields.Add(key, value)
                    skipWs ()

                    if pos < len && text.[pos] = ',' then
                        pos <- pos + 1
                    else
                        more <- false

                expectChar '}'
                JObj(List.ofSeq fields)
        | c when c = '-' || (c >= '0' && c <= '9') -> parseInt ()
        | c -> failwithf "unexpected character '%c' at offset %d" c pos

    let root = parseValue ()
    skipWs ()

    if pos <> len then
        failwithf "trailing content at offset %d" pos

    root

let tryField (name: string) (j: JVal) : JVal option =
    match j with
    | JObj fields -> fields |> List.tryFind (fun (k, _) -> k = name) |> Option.map snd
    | _ -> None

let field (name: string) (j: JVal) : JVal =
    match tryField name j with
    | Some v -> v
    | None -> failwithf "missing required JSON member '%s'" name

let asString (j: JVal) : string =
    match j with
    | JStr s -> s
    | _ -> failwithf "expected JSON string, got %A" j

let asNullableString (j: JVal) : string option =
    match j with
    | JNull -> None
    | JStr s -> Some s
    | _ -> failwithf "expected nullable JSON string, got %A" j

let asInt64 (j: JVal) : int64 =
    match j with
    | JInt n -> n
    | _ -> failwithf "expected JSON integer, got %A" j

let asBool (j: JVal) : bool =
    match j with
    | JBool b -> b
    | _ -> failwithf "expected JSON boolean, got %A" j

let asList (j: JVal) : JVal list =
    match j with
    | JArr xs -> xs
    | _ -> failwithf "expected JSON array, got %A" j
