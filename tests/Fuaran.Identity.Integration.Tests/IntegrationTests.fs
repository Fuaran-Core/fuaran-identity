// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// End-to-end integration tests running `Fuaran.Identity` and `Fuaran.Identity.AspNetCore` against the released
/// `Fuaran.UI.ServerDriven.AspNetCore` hosted endpoints, `Fuaran.MVU.Remote` sessions, and `Fuaran.MVU.Session`
/// op-stream logging on an in-memory ASP.NET Core `TestServer`.
module Fuaran.Identity.Integration.Tests.IntegrationTests

#nowarn "44"

open System
open System.Collections.Concurrent
open System.Collections.Generic
open System.IO
open System.Net
open System.Net.Http
open System.Text
open System.Threading
open System.Threading.Tasks
open Expecto
open Microsoft.AspNetCore.Builder
open Microsoft.AspNetCore.Http
open Microsoft.AspNetCore.TestHost
open Fuaran.Identity
open Fuaran.Identity.AspNetCore
open Fuaran.MVU
open Fuaran.UI
open Fuaran.UI.Types
open Fuaran.UI.OpStream.Replay
open Fuaran.UI.ServerDriven
open Fuaran.UI.ServerDriven.Validation
open Fuaran.UI.ServerDriven.AspNetCore
open Fuaran.UI.ServerDriven.AspNetCore.Endpoints

type private CounterModel = { Who: string; Count: int; Ticks: int }

type private CounterMsg =
    | Increment
    | ServerTick

let private counterCodec: Fuaran.MVU.Session.MessageCodec<CounterMsg> = {
    Fields =
        function
        | Increment -> [ "kind", "increment" ]
        | ServerTick -> [ "kind", "server-tick" ]
    Read =
        fun fields ->
            match List.tryFind (fun (k, _) -> k = "kind") fields with
            | Some(_, "increment") -> Ok Increment
            | Some(_, "server-tick") -> Ok ServerTick
            | _ -> Error "unknown message kind"
}

let private counterView (model: CounterModel) : Node<CounterMsg> =
    Fuaran.stack "root" {
        Defaults.stack with
            Children = [
                Fuaran.heading "who" {
                    Defaults.heading with
                        Text = TextSource.Literal(sprintf "Principal: %s" model.Who)
                }
                Fuaran.heading "count" {
                    Defaults.heading with
                        Text = TextSource.Literal(sprintf "Count: %d" model.Count)
                }
                Fuaran.heading "ticks" {
                    Defaults.heading with
                        Text = TextSource.Literal(sprintf "Ticks: %d" model.Ticks)
                }
                Fuaran.button "inc" {
                    Defaults.button with
                        Label = TextSource.Literal "+1"
                        OnClick = Action.Dispatch Increment
                }
            ]
    }

let rec private renderNodeHtml (node: Node<CounterMsg>) : string =
    match node.Kind with
    | NodeKind.Heading spec ->
        let text =
            match spec.Text with
            | TextSource.Literal s -> WebUtility.HtmlEncode s
            | _ -> ""

        sprintf "<div data-fuaran-node-id=\"%s\"><h%d>%s</h%d></div>" node.Id spec.Level text spec.Level
    | NodeKind.Button spec ->
        let label =
            match spec.Label with
            | TextSource.Literal s -> WebUtility.HtmlEncode s
            | _ -> ""

        sprintf "<div data-fuaran-node-id=\"%s\"><button type=\"button\">%s</button></div>" node.Id label
    | _ ->
        let inner =
            NodeChildren.children NodeChildren.Reach.kindHeld node
            |> List.map renderNodeHtml
            |> String.concat ""

        sprintf "<div data-fuaran-node-id=\"%s\">%s</div>" node.Id inner

let private counterComponent: Component<string, CounterModel, CounterMsg, unit, unit, Node<CounterMsg>> =
    Component.plain
        (fun who -> { Who = who; Count = 0; Ticks = 0 }, [])
        (fun msg model ->
            match msg with
            | Increment -> { model with Count = model.Count + 1 }, []
            | ServerTick -> { model with Ticks = model.Ticks + 1 }, [])
        (fun _ -> Map.empty)
        counterView

let private emptyInterpreter: Interpreter<CounterMsg, unit, unit> =
    Interpreter.create [] (fun () -> failwith "no effects declared") (fun _ () -> failwith "no resources declared")

type private ActiveHostedConnection = {
    Key: string
    SessionId: SessionId
    PrincipalString: string
    RemoteSession: Fuaran.MVU.Remote.Session<LiveEvent, CounterMsg, Node<CounterMsg>, DomPatch list>
    SessionLog: Fuaran.MVU.Session.Session<CounterMsg>
    PushTick: unit -> bool
}

type private HostedEnvironment
    (
        app: WebApplication,
        client: HttpClient,
        store: SessionStore,
        connections: ConnectionRegister,
        liveRegistry: ConnectionRegistry,
        replacements: ConcurrentQueue<SessionReplacement>,
        activeConns: ConcurrentDictionary<string, ActiveHostedConnection>,
        getClock: unit -> int64,
        setClock: int64 -> unit
    ) =
    member _.App = app
    member _.Client = client
    member _.Store = store
    member _.Connections = connections
    member _.LiveRegistry = liveRegistry
    member _.Replacements = replacements |> Seq.toList
    member _.ActiveConnections = activeConns.Values |> Seq.toList
    member _.Clock = getClock ()
    member _.SetClock(value: int64) = setClock value

    /// Push a server-initiated tick to every open hosted connection matching `predicate`, consulting
    /// `SessionAdapter.canPush` at the current clock reading before dispatching. Returns the count of
    /// connections that received the push.
    member _.PushServerTickWhere(predicate: ActiveHostedConnection -> bool) : int =
        let now = getClock ()
        let mutable delivered = 0

        for entry in activeConns.Values |> Seq.toList do
            if predicate entry && not entry.RemoteSession.IsClosed then
                if SessionAdapter.canPush now entry.SessionId app.Services then
                    if entry.PushTick() then
                        delivered <- delivered + 1

        delivered

    interface IDisposable with
        member _.Dispose() =
            client.Dispose()
            app.StopAsync().GetAwaiter().GetResult()
            (app :> IDisposable).Dispose()

let private parseCookieValue (cookieName: string) (response: HttpResponseMessage) : string option =
    match response.Headers.TryGetValues "Set-Cookie" with
    | false, _ -> Option.None
    | true, headers ->
        headers
        |> Seq.tryPick (fun raw ->
            let firstSegment = raw.Split(';').[0].Trim()
            let prefix = cookieName + "="

            if firstSegment.StartsWith(prefix, StringComparison.Ordinal) then
                let value = Uri.UnescapeDataString(firstSegment.Substring prefix.Length)

                if String.IsNullOrEmpty value then
                    Option.None
                else
                    Some value
            else
                Option.None)

let private withCookies (cookies: (string * string) list) (req: HttpRequestMessage) : HttpRequestMessage =
    let pairs =
        cookies
        |> List.filter (fun (_, v) -> not (String.IsNullOrEmpty v))
        |> List.map (fun (k, v) -> sprintf "%s=%s" k (Uri.EscapeDataString v))

    if not pairs.IsEmpty then
        req.Headers.Add("Cookie", String.concat "; " pairs)

    req

type private OpenSseStream = {
    Response: HttpResponseMessage
    Stream: Stream
    Reader: StreamReader
    ConnCookie: string
    Cancel: CancellationTokenSource
} with

    interface IDisposable with
        member this.Dispose() =
            try
                this.Cancel.Cancel()
            with _ ->
                ()

            this.Reader.Dispose()
            this.Stream.Dispose()
            this.Response.Dispose()
            this.Cancel.Dispose()

/// Read one complete SSE event block (`id: ...`, `event: patch`, `data: ...`, blank line) within a bounded timeout.
let private readNextSseFrameAsync (sse: OpenSseStream) : Task<string option> = task {
    use timeoutCts = new CancellationTokenSource(TimeSpan.FromMilliseconds 2000.0)

    use linked =
        CancellationTokenSource.CreateLinkedTokenSource(sse.Cancel.Token, timeoutCts.Token)

    let lines = ResizeArray<string>()
    let mutable finished = false
    let mutable eof = false

    try
        while not finished do
            let! line = sse.Reader.ReadLineAsync(linked.Token).AsTask()

            if isNull line then
                eof <- true
                finished <- true
            elif line.Length = 0 then
                if lines.Count > 0 then
                    finished <- true
            else
                lines.Add line

        if eof && lines.Count = 0 then
            return Option.None
        else
            return Some(String.concat "\n" lines)
    with :? OperationCanceledException ->
        return failtest "timed out waiting for next SSE frame on live stream"
}

/// Assert that an open SSE stream closes (reaches EOF) within a bounded timeout.
let private expectStreamClosedAsync (label: string) (sse: OpenSseStream) : Task =
    task {
        use timeoutCts = new CancellationTokenSource(TimeSpan.FromMilliseconds 1200.0)

        use linked =
            CancellationTokenSource.CreateLinkedTokenSource(sse.Cancel.Token, timeoutCts.Token)

        try
            let mutable atEof = false

            while not atEof do
                let! line = sse.Reader.ReadLineAsync(linked.Token).AsTask()

                if isNull line then
                    atEof <- true
        with :? OperationCanceledException ->
            failtestf "%s: expected SSE stream to close and reach EOF, but stream remained open" label
    }
    :> Task

let private startHostedEnvironment
    (initialNow: int64)
    (idleLimit: int64)
    (absoluteLimit: int64)
    : Task<HostedEnvironment> =
    task {
        let mutable now = initialNow
        let getClock () = Volatile.Read(&now)
        let setClock v = Volatile.Write(&now, v)
        let store = MemoryStore.createSessions ()
        let connections = ConnectionRegister.create ()
        let replacements = ConcurrentQueue<SessionReplacement>()
        let activeConns = ConcurrentDictionary<string, ActiveHostedConnection>()
        let liveRegistryCell: ConnectionRegistry option ref = ref Option.None

        let adapterOpts = {
            AdapterConfig.defaults with
                Store = Some store
                SignIn =
                    Some {
                        Issuer = "https://idp.example"
                        CallbackPath = "/auth/signin"
                    }
                CookieName = "fuaran-session"
                AntiForgeryFieldName = "__fuaran_csrf"
                IdleLimit = idleLimit
                AbsoluteLimit = absoluteLimit
                Clock = getClock
                Paths = [ PathRule.allowAnonymous "/"; PathRule.requireSession "/live" ]
                FormProtectedPaths = [ "/auth/signout" ]
                Connections = Some connections
                OnSessionReplaced = Some(fun repl -> replacements.Enqueue repl)
        }

        let builder = WebApplication.CreateBuilder()
        builder.WebHost.UseTestServer() |> ignore
        builder.Services.AddFuaranIdentitySessions(adapterOpts) |> ignore
        let app = builder.Build()
        app.UseFuaranIdentitySessions() |> ignore

        app.MapGet(
            "/",
            Func<HttpContext, Task>(fun ctx ->
                let principal = SessionAdapter.resolvePrincipal ctx
                let csrf = SessionAdapter.antiForgeryToken ctx |> Option.defaultValue ""
                ctx.Response.WriteAsync(sprintf "%s|%s" principal csrf))
        )
        |> ignore

        app.MapPost(
            "/auth/signin",
            Func<HttpContext, Task>(fun ctx ->
                task {
                    let user =
                        match ctx.Request.Query.TryGetValue "user" with
                        | true, v when v.Count > 0 -> string v.[0]
                        | _ -> "alice"

                    let subject = {
                        Issuer = "https://idp.example"
                        Id = user
                    }

                    let! _ = SessionAdapter.signIn subject (SessionMethod.Custom "stand-in") ctx
                    let principal = SessionAdapter.resolvePrincipal ctx
                    let csrf = SessionAdapter.antiForgeryToken ctx |> Option.defaultValue ""
                    do! ctx.Response.WriteAsync(sprintf "%s|%s" principal csrf)
                }
                :> Task)
        )
        |> ignore

        app.MapPost("/auth/signout", Func<HttpContext, Task>(SessionAdapter.handleSignOut))
        |> ignore

        let driverServices = Driver.DriverServices.createPermissive renderNodeHtml
        let mvuChannel = Fuaran.MVU.Remote.Channel.named "counter"

        let logKey =
            match Fuaran.MVU.Session.CommitmentKey.OfBytes(Array.create 32 7uy) with
            | Ok k -> k
            | Error why -> invalidOp why

        let connect: LiveHostConnectionFactory =
            fun request -> async {
                match SessionAdapter.trySplitConnectionPrincipal request.Principal with
                | Option.None ->
                    return
                        invalidOp
                            "unauthenticated request reached LiveHostConnectionFactory behind RequireSession middleware"
                | Some(sessionId, principalString) ->
                    let connGate = obj ()
                    let mutable callSeq = 0L

                    let pushPatches (frameNumber: int64) (patches: DomPatch list) =
                        request.Channel.Push {
                            Seq = int frameNumber
                            Patches = patches
                            Effects = []
                        }

                    let remoteSpec: Fuaran.MVU.Remote.Remote<LiveEvent, CounterMsg, Node<CounterMsg>, DomPatch list> = {
                        Fuaran.MVU.Remote.Remote.create
                            (fun view ev ->
                                Driver.resolveEvent driverServices view ev
                                |> Result.map _.Messages
                                |> Result.mapError RejectReason.describe)
                            (fun view -> [ DomPatch.ReplaceFragment("root", renderNodeHtml view) ])
                            (fun prev next ->
                                let ops = TreeOpDiff.diff prev next
                                Lowering.lowerScript renderNodeHtml prev ops)
                            (function
                             | Fuaran.MVU.Remote.Frame.Baseline(n, patches) -> pushPatches n patches
                             | Fuaran.MVU.Remote.Frame.Patch(n, patches) -> pushPatches n patches
                             | Fuaran.MVU.Remote.Frame.Effect _ -> ()
                             | Fuaran.MVU.Remote.Frame.Refused _ -> ()) with
                            Threads = Fuaran.MVU.Remote.Threads.Checked
                    }

                    let remoteSession =
                        match
                            Fuaran.MVU.Remote.Session.Open(mvuChannel, Some(Principal.User principalString), remoteSpec)
                        with
                        | Ok s -> s
                        | Error why -> invalidOp (sprintf "Fuaran.MVU.Remote.Session.Open refused: %A" why)

                    let logStore = Fuaran.MVU.Session.Store.inMemory ()

                    let logOpts =
                        Fuaran.MVU.Session.SessionOptions.create
                            "fuaran-identity-integration"
                            "0.1.0"
                            counterCodec
                            logKey

                    let sessionLog: Fuaran.MVU.Session.Session<CounterMsg> =
                        match Fuaran.MVU.Session.Session.Open(logOpts, logStore) with
                        | Ok log -> log
                        | Error why -> invalidOp (sprintf "Fuaran.MVU.Session.Session.Open failed: %s" why)

                    let mvuHost: Host<CounterModel, CounterMsg, unit, unit, Node<CounterMsg>> = {
                        Host.create getClock 42UL ignore with
                            Record = sessionLog.Record
                    }

                    let runtime =
                        lock connGate (fun () ->
                            remoteSession.Run(counterComponent, emptyInterpreter, mvuHost, principalString))

                    let pushTick () : bool =
                        lock connGate (fun () ->
                            if remoteSession.IsClosed then
                                false
                            else
                                match runtime.Dispatch(ServerTick, Principal.Host) with
                                | Ok _ -> true
                                | Error _ -> false)

                    let hostedEntry = {
                        Key = request.Key
                        SessionId = sessionId
                        PrincipalString = principalString
                        RemoteSession = remoteSession
                        SessionLog = sessionLog
                        PushTick = pushTick
                    }

                    activeConns[request.Key] <- hostedEntry

                    let regHandle =
                        connections.Register(
                            sessionId,
                            fun () ->
                                activeConns.TryRemove request.Key |> ignore
                                lock connGate (fun () -> remoteSession.Close())
                                request.Channel.Close()
                                liveRegistryCell.Value |> Option.iter (fun r -> r.Remove request.Key)
                        )

                    request.Lifetime.Register(fun () ->
                        activeConns.TryRemove request.Key |> ignore
                        regHandle.Dispose())
                    |> ignore

                    return {
                        Handle =
                            fun ev ->
                                lock connGate (fun () ->
                                    if remoteSession.IsClosed then
                                        LiveAdmission.Refused
                                    else
                                        callSeq <- callSeq + 1L

                                        remoteSession.Receive {
                                            Sequence = callSeq
                                            Applied = int64 ev.LastSeq
                                            Request = Fuaran.MVU.Remote.Request.Event ev
                                        }

                                        LiveAdmission.Accepted)
                        Reattach =
                            fun lastSeq attach ->
                                lock connGate (fun () ->
                                    attach ()

                                    if not remoteSession.IsClosed then
                                        callSeq <- callSeq + 1L

                                        remoteSession.Receive {
                                            Sequence = callSeq
                                            Applied = int64 lastSeq
                                            Request = Fuaran.MVU.Remote.Request.Resync
                                        })
                    }
            }

        let liveConfig = {
            defaultAsyncConfig<CounterModel, CounterMsg> () with
                Secret = Array.create 32 9uy
                ResolvePrincipal = SessionAdapter.resolveConnectionPrincipal
        }

        let liveRegistry = mapFuaranLiveHosted app liveConfig connect
        liveRegistry.ReconnectGrace <- TimeSpan.Zero
        liveRegistryCell.Value <- Some liveRegistry

        do! app.StartAsync()
        let client = app.GetTestClient()
        client.BaseAddress <- Uri "https://localhost"

        return
            new HostedEnvironment(
                app,
                client,
                store,
                connections,
                liveRegistry,
                replacements,
                activeConns,
                getClock,
                setClock
            )
    }

let private openLiveStreamAsync
    (env: HostedEnvironment)
    (sessionCookie: string)
    (existingConnCookie: string option)
    (lastEventId: int option)
    : Task<OpenSseStream> =
    task {
        let cancel = new CancellationTokenSource()
        let req = new HttpRequestMessage(HttpMethod.Get, "/live/stream")

        let cookies = [
            "fuaran-session", sessionCookie
            match existingConnCookie with
            | Some c -> "fuaran-conn", c
            | Option.None -> ()
        ]

        withCookies cookies req |> ignore

        match lastEventId with
        | Some seqId -> req.Headers.Add("Last-Event-ID", string seqId)
        | Option.None -> ()

        let! resp = env.Client.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cancel.Token)
        Expect.equal resp.StatusCode HttpStatusCode.OK "GET /live/stream answers 200 OK"

        let connCookie =
            match parseCookieValue "fuaran-conn" resp, existingConnCookie with
            | Some fresh, _ -> fresh
            | Option.None, Some prior -> prior
            | Option.None, Option.None -> failtest "expected Set-Cookie for fuaran-conn on fresh stream open"

        let! stream = resp.Content.ReadAsStreamAsync(cancel.Token)
        let reader = new StreamReader(stream, Encoding.UTF8)

        return {
            Response = resp
            Stream = stream
            Reader = reader
            ConnCookie = connCookie
            Cancel = cancel
        }
    }

let private postClickAsync
    (env: HostedEnvironment)
    (sessionCookie: string)
    (connCookie: string)
    (lastSeq: int)
    : Task<HttpStatusCode> =
    task {
        use req = new HttpRequestMessage(HttpMethod.Post, "/live/event")
        req.Headers.Add("Origin", "https://localhost")

        withCookies [ "fuaran-session", sessionCookie; "fuaran-conn", connCookie ] req
        |> ignore

        let payload = sprintf """{"nodeId":"inc","event":"click","lastSeq":%d}""" lastSeq
        req.Content <- new StringContent(payload, Encoding.UTF8, "application/json")
        use! resp = env.Client.SendAsync req
        return resp.StatusCode
    }

let private signInAsync
    (env: HostedEnvironment)
    (existingSessionCookie: string option)
    (user: string)
    : Task<string * string * string> =
    task {
        use req =
            new HttpRequestMessage(HttpMethod.Post, sprintf "/auth/signin?user=%s" user)

        req.Headers.Add("Origin", "https://localhost")

        match existingSessionCookie with
        | Some c -> withCookies [ "fuaran-session", c ] req |> ignore
        | Option.None -> ()

        use! resp = env.Client.SendAsync req
        Expect.equal resp.StatusCode HttpStatusCode.OK "POST /auth/signin succeeds"
        let newCookie = (parseCookieValue "fuaran-session" resp).Value
        let! body = resp.Content.ReadAsStringAsync()
        let parts = body.Split '|'
        return newCookie, parts.[0], parts.[1]
    }

let private signOutAsync (env: HostedEnvironment) (sessionCookie: string) (csrfToken: string) : Task<HttpStatusCode> = task {
    use req = new HttpRequestMessage(HttpMethod.Post, "/auth/signout")
    req.Headers.Add("Origin", "https://localhost")
    withCookies [ "fuaran-session", sessionCookie ] req |> ignore
    req.Content <- new FormUrlEncodedContent([ KeyValuePair("__fuaran_csrf", csrfToken) ])
    use! resp = env.Client.SendAsync req
    return resp.StatusCode
}

let tests: Test =
    testList "Fuaran.Identity.Integration" [

        testCaseAsync "probe 1: a stream opened as an anonymous visitor before sign-in ends at sign-in"
        <| async {
            do!
                (task {
                    use! env = startHostedEnvironment 1000L 600L 3600L

                    use! homeResp = env.Client.GetAsync "/"
                    let anonCookie = (parseCookieValue "fuaran-session" homeResp).Value
                    let! homeBody = homeResp.Content.ReadAsStringAsync()
                    let anonPrincipal = (homeBody.Split '|').[0]

                    use! anonStream = openLiveStreamAsync env anonCookie Option.None Option.None
                    let! baselineOpt = readNextSseFrameAsync anonStream
                    Expect.isSome baselineOpt "anonymous stream receives initial baseline frame"
                    Expect.stringContains baselineOpt.Value anonPrincipal "baseline renders anonymous principal"

                    let! clickStatus = postClickAsync env anonCookie anonStream.ConnCookie 1
                    Expect.equal clickStatus HttpStatusCode.NoContent "anonymous click accepted"
                    let! patchOpt = readNextSseFrameAsync anonStream
                    Expect.isSome patchOpt "anonymous stream receives click patch"
                    Expect.stringContains patchOpt.Value "Count: 1" "anonymous count increments to 1"

                    // Sign in as alice while anonymous stream is open
                    let! aliceCookie, alicePrincipal, _ = signInAsync env (Some anonCookie) "alice"
                    Expect.notEqual aliceCookie anonCookie "sign-in rotates session cookie"
                    Expect.equal alicePrincipal "19:https://idp.examplealice" "alice canonical Subject string"

                    Expect.equal
                        env.Replacements
                        [
                            {
                                EndedSessionId = SessionId anonCookie
                                StartedSessionId = SessionId aliceCookie
                            }
                        ]
                        "OnSessionReplaced notifies host of ended anonymous session and started signed-in session"

                    // Anonymous stream must close immediately at sign-in, and later pushes find zero anonymous connections
                    do! expectStreamClosedAsync "anonymous stream opened before sign-in" anonStream

                    let pushedAfter =
                        env.PushServerTickWhere(fun c -> c.PrincipalString = anonPrincipal)

                    Expect.equal pushedAfter 0 "subsequent push to replaced anonymous session finds no connection"
                })
                |> Async.AwaitTask
        }

        testCaseAsync "probe 2: a signed-in stream ends at sign-out and a later push finds no connection"
        <| async {
            do!
                (task {
                    use! env = startHostedEnvironment 1000L 600L 3600L

                    let! aliceCookie, alicePrincipal, aliceCsrf = signInAsync env Option.None "alice"
                    use! aliceStream = openLiveStreamAsync env aliceCookie Option.None Option.None

                    let! baselineOpt = readNextSseFrameAsync aliceStream
                    Expect.isSome baselineOpt "signed-in stream receives initial baseline"
                    Expect.stringContains baselineOpt.Value alicePrincipal "baseline shows signed-in principal"

                    let! clickStatus = postClickAsync env aliceCookie aliceStream.ConnCookie 1
                    Expect.equal clickStatus HttpStatusCode.NoContent "signed-in click accepted"
                    let! clickFrame = readNextSseFrameAsync aliceStream
                    Expect.stringContains clickFrame.Value "Count: 1" "signed-in click increments count"

                    // Confirm Fuaran.MVU.Session recorded boot + external step under the canonical core principal string
                    let activeEntry = env.ActiveConnections |> List.exactlyOne

                    Expect.equal
                        activeEntry.PrincipalString
                        alicePrincipal
                        "remote MVU runtime principal is core string form"

                    Expect.equal activeEntry.SessionLog.Count 2 "MVU session op-stream recorded boot and click steps"

                    // Server push reaches stream while signed in
                    let pushedBefore =
                        env.PushServerTickWhere(fun c -> c.PrincipalString = alicePrincipal)

                    Expect.equal pushedBefore 1 "server push delivered while signed in"
                    let! tickFrame = readNextSseFrameAsync aliceStream
                    Expect.stringContains tickFrame.Value "Ticks: 1" "signed-in stream receives pushed tick"

                    // Sign out
                    let! signOutStatus = signOutAsync env aliceCookie aliceCsrf
                    Expect.equal signOutStatus HttpStatusCode.NoContent "sign-out answers 204 No Content"

                    // Stream must close immediately and subsequent server push must find zero live connections
                    do! expectStreamClosedAsync "signed-in stream after sign-out" aliceStream
                    Expect.isTrue activeEntry.RemoteSession.IsClosed "remote MVU session closed on sign-out"

                    let pushedAfter =
                        env.PushServerTickWhere(fun c -> c.PrincipalString = alicePrincipal)

                    Expect.equal pushedAfter 0 "later server push after sign-out finds no connection"

                    // Inbound click on signed-out cookies fails closed 401
                    let! staleClick = postClickAsync env aliceCookie aliceStream.ConnCookie 3
                    Expect.equal staleClick HttpStatusCode.Unauthorized "click after sign-out fails closed 401"
                })
                |> Async.AwaitTask
        }

        testCaseAsync
            "probe 3: reconnect after session change issues a fresh connection cookie and returns a whole page for the new user"
        <| async {
            do!
                (task {
                    use! env = startHostedEnvironment 1000L 600L 3600L

                    use! homeResp = env.Client.GetAsync "/"
                    let anonCookie = (parseCookieValue "fuaran-session" homeResp).Value
                    use! oldStream = openLiveStreamAsync env anonCookie Option.None Option.None
                    let! _ = readNextSseFrameAsync oldStream
                    let! _ = postClickAsync env anonCookie oldStream.ConnCookie 1
                    let! _ = readNextSseFrameAsync oldStream

                    // Sign in as bob; browser EventSource reconnects when the old stream closes
                    let! bobCookie, bobPrincipal, _ = signInAsync env (Some anonCookie) "bob"
                    do! expectStreamClosedAsync "pre-reconnect anonymous stream" oldStream

                    // Reconnect carrying Last-Event-ID: 2, the OLD connection cookie, and bob's NEW session cookie
                    use! reconnected = openLiveStreamAsync env bobCookie (Some oldStream.ConnCookie) (Some 2)

                    Expect.notEqual
                        reconnected.ConnCookie
                        oldStream.ConnCookie
                        "transport rejects old connection token for new session and issues a fresh connection cookie"

                    let! freshBaseline = readNextSseFrameAsync reconnected
                    Expect.isSome freshBaseline "reconnect delivers whole baseline frame for bob"

                    Expect.stringContains
                        freshBaseline.Value
                        "ReplaceFragment"
                        "reconnect sends full root fragment replacement"

                    Expect.stringContains freshBaseline.Value bobPrincipal "whole page shows bob's principal"
                    Expect.stringContains freshBaseline.Value "Count: 0" "bob starts with fresh model Count: 0"

                    let! bobClick = postClickAsync env bobCookie reconnected.ConnCookie 1
                    Expect.equal bobClick HttpStatusCode.NoContent "click on reconnected stream succeeds"
                    let! bobPatch = readNextSseFrameAsync reconnected
                    Expect.stringContains bobPatch.Value "Count: 1" "bob's reconnected stream updates to Count: 1"
                })
                |> Async.AwaitTask
        }

        testCaseAsync
            "probe 4: a user on two devices who signs out on one closes that device's stream and keeps the other's stream"
        <| async {
            do!
                (task {
                    use! env = startHostedEnvironment 1000L 600L 3600L

                    // Same user (alice) signs in independently on two devices
                    let! device1Session, alicePrincipal, device1Csrf = signInAsync env Option.None "alice"
                    let! device2Session, _, _ = signInAsync env Option.None "alice"
                    Expect.notEqual device1Session device2Session "two devices receive distinct session identifiers"

                    use! stream1 = openLiveStreamAsync env device1Session Option.None Option.None
                    use! stream2 = openLiveStreamAsync env device2Session Option.None Option.None

                    let! base1 = readNextSseFrameAsync stream1
                    let! base2 = readNextSseFrameAsync stream2
                    Expect.stringContains base1.Value alicePrincipal "device 1 baseline shows alice"
                    Expect.stringContains base2.Value alicePrincipal "device 2 baseline shows alice"

                    // Device 1 signs out
                    let! signOut1 = signOutAsync env device1Session device1Csrf
                    Expect.equal signOut1 HttpStatusCode.NoContent "device 1 sign-out answers 204"

                    // Device 1's stream closes; Device 2's stream stays open and receives both server pushes and clicks!
                    do! expectStreamClosedAsync "device 1 stream after device 1 sign-out" stream1

                    let pushed = env.PushServerTickWhere(fun c -> c.PrincipalString = alicePrincipal)
                    Expect.equal pushed 1 "push to alice reaches exactly device 2's still-open connection"
                    let! tick2 = readNextSseFrameAsync stream2

                    Expect.stringContains
                        tick2.Value
                        "Ticks: 1"
                        "device 2 receives server push after device 1 signed out"

                    let! click2 = postClickAsync env device2Session stream2.ConnCookie 2
                    Expect.equal click2 HttpStatusCode.NoContent "device 2 click succeeds"
                    let! patch2 = readNextSseFrameAsync stream2
                    Expect.stringContains patch2.Value "Count: 1" "device 2 count increments cleanly"
                })
                |> Async.AwaitTask
        }

        testCaseAsync
            "probe 5: a watcher with an open stream swept across IdleLimit is not refused as idle, and ends cleanly when signed out"
        <| async {
            do!
                (task {
                    use! env = startHostedEnvironment 1000L 600L 3600L

                    use! homeResp = env.Client.GetAsync "/"
                    let watcherCookie = (parseCookieValue "fuaran-session" homeResp).Value
                    let! homeBody = homeResp.Content.ReadAsStringAsync()
                    let watcherCsrf = (homeBody.Split '|').[1]

                    use! watcherStream = openLiveStreamAsync env watcherCookie Option.None Option.None
                    let! _ = readNextSseFrameAsync watcherStream

                    // Watcher sends zero clicks for 1500 clock units (> 2.5x IdleLimit of 600) while periodic sweeps run
                    for reading in [ 1400L; 1800L; 2200L; 2500L ] do
                        env.SetClock reading
                        SessionAdapter.sweep reading env.App.Services

                    // Server pushes a frame at t = 2500 while watcher is passively viewing
                    let pushed = env.PushServerTickWhere(fun _ -> true)
                    Expect.equal pushed 1 "server push reaches passive watcher past initial idle window"
                    let! tickFrame = readNextSseFrameAsync watcherStream
                    Expect.stringContains tickFrame.Value "Ticks: 1" "watcher receives pushed tick"

                    // Watcher's first click at t = 2550 (1550 ticks after opening, well past 600 IdleLimit) succeeds!
                    env.SetClock 2550L
                    let! clickStatus = postClickAsync env watcherCookie watcherStream.ConnCookie 2

                    Expect.equal
                        clickStatus
                        HttpStatusCode.NoContent
                        "watcher click after passive viewing is NOT refused as idle"

                    let! clickFrame = readNextSseFrameAsync watcherStream
                    Expect.stringContains clickFrame.Value "Count: 1" "watcher click updates model"

                    // Signing out the watcher closes the stream immediately
                    let! signOutStatus = signOutAsync env watcherCookie watcherCsrf
                    Expect.equal signOutStatus HttpStatusCode.NoContent "watcher sign-out succeeds"
                    do! expectStreamClosedAsync "watcher stream on sign-out" watcherStream
                })
                |> Async.AwaitTask
        }

        testCaseAsync "probe 6: an open stream ends when the clock reaches the session's absolute ExpiresAt limit"
        <| async {
            do!
                (task {
                    // Issued at t = 1000 with IdleLimit = 600, AbsoluteLimit = 3600 -> ExpiresAt = 4600
                    use! env = startHostedEnvironment 1000L 600L 3600L

                    let! aliceCookie, alicePrincipal, _ = signInAsync env Option.None "alice"
                    use! aliceStream = openLiveStreamAsync env aliceCookie Option.None Option.None
                    let! _ = readNextSseFrameAsync aliceStream

                    // Regularly swept every 500 units up to 4599 (1 unit before ExpiresAt): stays alive despite continuous use
                    for reading in [ 1500L; 2000L; 2500L; 3000L; 3500L; 4000L; 4500L; 4599L ] do
                        env.SetClock reading
                        SessionAdapter.sweep reading env.App.Services

                    let pushedBeforeExpiry =
                        env.PushServerTickWhere(fun c -> c.PrincipalString = alicePrincipal)

                    Expect.equal pushedBeforeExpiry 1 "stream still receives pushes at ExpiresAt - 1 (4599)"
                    let! preExpiryFrame = readNextSseFrameAsync aliceStream
                    Expect.stringContains preExpiryFrame.Value "Ticks: 1" "received push at 4599"

                    // Clock reaches exact ExpiresAt (4600): sweep closes the stream despite recent use at 4599
                    env.SetClock 4600L
                    SessionAdapter.sweep 4600L env.App.Services
                    do! expectStreamClosedAsync "open stream at exact ExpiresAt (4600)" aliceStream

                    let pushedAtExpiry =
                        env.PushServerTickWhere(fun c -> c.PrincipalString = alicePrincipal)

                    Expect.equal pushedAtExpiry 0 "no connection remains to receive pushes at ExpiresAt"

                    let! expiredClick = postClickAsync env aliceCookie aliceStream.ConnCookie 2
                    Expect.equal expiredClick HttpStatusCode.Unauthorized "click at ExpiresAt fails closed 401"
                })
                |> Async.AwaitTask
        }
    ]
