// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

/// In-memory ASP.NET Core TestServer suite verifying `Fuaran.Identity.AspNetCore`: classified configuration,
/// single-lookup per-request caching, cookie attributes, anonymous session issuance, stand-in sign-in and sign-out,
/// idle and absolute time limits at exact boundaries, cross-site and constant-time form anti-forgery checks,
/// opaque 401 and 403 refusals, and the four host principal projections.
module Fuaran.Identity.AspNetCore.Tests.AdapterTests

open System
open System.Collections.Concurrent
open System.Collections.Generic
open System.Net
open System.Net.Http
open System.Text
open System.Threading
open System.Threading.Tasks
open Expecto
open Microsoft.AspNetCore.Builder
open Microsoft.AspNetCore.Http
open Microsoft.AspNetCore.TestHost
open Microsoft.Extensions.Logging
open Fuaran.Identity
open Fuaran.Identity.AspNetCore

type private LogEntry = {
    Category: string
    Level: LogLevel
    Message: string
}

type private MemoryLogger(category: string, sink: ConcurrentQueue<LogEntry>) =
    interface ILogger with
        member _.BeginScope<'TState>(_state: 'TState) : IDisposable =
            { new IDisposable with
                member _.Dispose() = ()
            }

        member _.IsEnabled(_level: LogLevel) : bool = true

        member _.Log<'TState>
            (level: LogLevel, _eventId: EventId, state: 'TState, ex: exn, formatter: Func<'TState, exn, string>)
            : unit =
            let msg = formatter.Invoke(state, ex)

            sink.Enqueue {
                Category = category
                Level = level
                Message = msg
            }

type private MemoryLoggerProvider(sink: ConcurrentQueue<LogEntry>) =
    interface ILoggerProvider with
        member _.CreateLogger(category: string) : ILogger = MemoryLogger(category, sink) :> ILogger
        member _.Dispose() = ()

type private InstrumentedStore = {
    Store: SessionStore
    FindCount: unit -> int
    PutCount: unit -> int
    RemoveCount: unit -> int
    ResetCounts: unit -> unit
}

let private createInstrumentedStore () : InstrumentedStore =
    let inner = MemoryStore.createSessions ()
    let mutable finds = 0
    let mutable puts = 0
    let mutable removes = 0

    let store: SessionStore = {
        Find =
            fun id -> async {
                Interlocked.Increment(&finds) |> ignore
                return! inner.Find id
            }
        Put =
            fun id record -> async {
                Interlocked.Increment(&puts) |> ignore
                return! inner.Put id record
            }
        Remove =
            fun id -> async {
                Interlocked.Increment(&removes) |> ignore
                return! inner.Remove id
            }
    }

    {
        Store = store
        FindCount = fun () -> Volatile.Read(&finds)
        PutCount = fun () -> Volatile.Read(&puts)
        RemoveCount = fun () -> Volatile.Read(&removes)
        ResetCounts =
            fun () ->
                Interlocked.Exchange(&finds, 0) |> ignore
                Interlocked.Exchange(&puts, 0) |> ignore
                Interlocked.Exchange(&removes, 0) |> ignore
    }

type private ParsedCookie = {
    Name: string
    Value: string
    Attributes: Set<string>
}

let private parseSetCookie (cookieName: string) (response: HttpResponseMessage) : ParsedCookie option =
    match response.Headers.TryGetValues "Set-Cookie" with
    | false, _ -> Option.None
    | true, values ->
        values
        |> Seq.tryPick (fun raw ->
            let parts =
                raw.Split(';') |> Array.map _.Trim() |> Array.filter (fun s -> s.Length > 0)

            if parts.Length = 0 then
                Option.None
            else
                let eqIdx = parts.[0].IndexOf '='

                if eqIdx <= 0 then
                    Option.None
                else
                    let name = parts.[0].Substring(0, eqIdx)
                    let value = parts.[0].Substring(eqIdx + 1)

                    if name = cookieName then
                        let attrs = parts.[1..] |> Array.map _.ToLowerInvariant() |> Set.ofArray

                        Some {
                            Name = name
                            Value = value
                            Attributes = attrs
                        }
                    else
                        Option.None)

let private assertCookieAttributes (label: string) (parsed: ParsedCookie) : unit =
    Expect.isTrue (parsed.Attributes.Contains "httponly") (sprintf "%s carries HttpOnly" label)
    Expect.isTrue (parsed.Attributes.Contains "secure") (sprintf "%s carries Secure" label)
    Expect.isTrue (parsed.Attributes.Contains "samesite=lax") (sprintf "%s carries SameSite=Lax" label)
    Expect.isTrue (parsed.Attributes.Contains "path=/") (sprintf "%s carries Path=/" label)

let private assertOpaqueRefusal
    (expectedStatus: HttpStatusCode)
    (forbiddenTokens: string list)
    (response: HttpResponseMessage)
    : Task =
    task {
        Expect.equal response.StatusCode expectedStatus "refusal HTTP status code"
        let! bodyBytes = response.Content.ReadAsByteArrayAsync()
        Expect.equal bodyBytes.Length 0 "refusal response body must be zero bytes"

        let headerDump =
            [
                for h in response.Headers do
                    yield h.Key + ":" + String.concat "," h.Value
                for h in response.Content.Headers do
                    yield h.Key + ":" + String.concat "," h.Value
            ]
            |> String.concat "\n"

        let refusalWords = [
            "NonePresented"
            "none_presented"
            "Malformed"
            "malformed"
            "Unknown"
            "unknown"
            "Revoked"
            "revoked"
            "Expired"
            "expired"
            "Idle"
            "idle"
            "SessionsOnly"
            "csrf"
        ]

        for token in refusalWords @ forbiddenTokens do
            if not (String.IsNullOrEmpty token) then
                Expect.isFalse
                    (headerDump.Contains(token, StringComparison.OrdinalIgnoreCase))
                    (sprintf "refusal headers must not leak '%s'" token)
    }
    :> Task

type private TestHostHandle
    (app: WebApplication, client: HttpClient, logs: ConcurrentQueue<LogEntry>, downstreamHits: unit -> int) =
    member _.App = app
    member _.Client = client
    member _.Logs = logs |> Seq.toList

    member _.AdapterLogs =
        logs
        |> Seq.filter (fun l -> l.Category = "Fuaran.Identity.AspNetCore")
        |> Seq.toList

    member _.DownstreamHits = downstreamHits ()

    interface IAsyncDisposable with
        member _.DisposeAsync() : ValueTask =
            ValueTask(
                task {
                    client.Dispose()
                    do! app.StopAsync()
                    do! app.DisposeAsync()
                }
            )

let private startTestHost (options: AdapterOptions) : Task<TestHostHandle> = task {
    let logs = ConcurrentQueue<LogEntry>()
    let mutable hits = 0
    let builder = WebApplication.CreateBuilder()
    builder.WebHost.UseTestServer() |> ignore
    builder.Logging.ClearProviders() |> ignore
    builder.Logging.AddProvider(new MemoryLoggerProvider(logs)) |> ignore
    builder.Logging.SetMinimumLevel(LogLevel.Information) |> ignore

    builder.Services.AddFuaranIdentitySessions(options) |> ignore

    let app = builder.Build()
    app.UseFuaranIdentitySessions() |> ignore

    let recordHit () = Interlocked.Increment(&hits) |> ignore

    app.MapGet(
        "/",
        Func<HttpContext, Task>(fun ctx ->
            recordHit ()
            let principal = SessionAdapter.resolvePrincipal ctx
            let csrf = SessionAdapter.antiForgeryToken ctx |> Option.defaultValue ""
            ctx.Response.Headers["X-Test-Principal"] <- principal
            ctx.Response.Headers["X-Test-Csrf"] <- csrf
            ctx.Response.WriteAsync(sprintf "%s|%s" principal csrf))
    )
    |> ignore

    app.MapGet(
        "/live/stream",
        Func<HttpContext, Task>(fun ctx ->
            recordHit ()
            let principal = SessionAdapter.resolvePrincipal ctx
            ctx.Response.WriteAsync principal)
    )
    |> ignore

    app.MapPost(
        "/live/event",
        Func<HttpContext, Task>(fun ctx ->
            recordHit ()
            let principal = SessionAdapter.resolvePrincipal ctx
            ctx.Response.Headers["X-Test-Principal"] <- principal
            ctx.Response.StatusCode <- StatusCodes.Status204NoContent
            Task.CompletedTask)
    )
    |> ignore

    app.MapPost(
        "/form/submit",
        Func<HttpContext, Task>(fun ctx ->
            recordHit ()
            let principal = SessionAdapter.resolvePrincipal ctx
            ctx.Response.WriteAsync principal)
    )
    |> ignore

    app.MapGet(
        "/account",
        Func<HttpContext, Task>(fun ctx ->
            recordHit ()
            let principal = SessionAdapter.resolvePrincipal ctx

            let subjectText =
                SessionAdapter.trySubject ctx
                |> Option.map Subject.format
                |> Option.defaultValue ""

            ctx.Response.WriteAsync(sprintf "%s|%s" principal subjectText))
    )
    |> ignore

    app.MapGet(
        "/double-check",
        Func<HttpContext, Task>(fun ctx ->
            recordHit ()
            let d1 = SessionAdapter.decide ctx
            let p1 = SessionAdapter.resolvePrincipal ctx
            let s1 = SessionAdapter.trySubject ctx
            let f1 = SessionAdapter.tryPrincipalForm ctx
            let t1 = SessionAdapter.antiForgeryToken ctx
            let d2 = SessionAdapter.decide ctx

            Expect.equal d1 d2 "two calls on one HttpContext return identical Decision"
            Expect.isTrue t1.IsSome "active session exposes anti-forgery token"
            Expect.isTrue f1.IsSome "active session exposes PrincipalForm"
            let _ = s1
            ctx.Response.WriteAsync p1)
    )
    |> ignore

    app.MapGet(
        "/unguarded/twice",
        Func<HttpContext, Task>(fun ctx ->
            recordHit ()
            let d1 = SessionAdapter.decide ctx
            let d2 = SessionAdapter.decide ctx
            let p = SessionAdapter.resolvePrincipal ctx
            Expect.equal d1 d2 "two direct decide calls on unguarded route return identical Decision"
            ctx.Response.WriteAsync p)
    )
    |> ignore

    app.MapPost(
        "/auth/standin-signin",
        Func<HttpContext, Task>(fun ctx ->
            task {
                recordHit ()

                let user =
                    match ctx.Request.Query.TryGetValue "user" with
                    | true, v when v.Count > 0 -> v.[0]
                    | _ -> "alice"

                let subject = {
                    Issuer = "https://idp.example"
                    Id = user
                }

                let! _newId = SessionAdapter.signIn subject (SessionMethod.Custom "stand-in") ctx
                let principalAfter = SessionAdapter.resolvePrincipal ctx
                let csrfAfter = SessionAdapter.antiForgeryToken ctx |> Option.defaultValue ""
                ctx.Response.Headers["X-Test-Principal"] <- principalAfter
                ctx.Response.Headers["X-Test-Csrf"] <- csrfAfter
                do! ctx.Response.WriteAsync(sprintf "%s|%s" principalAfter csrfAfter)
            }
            :> Task)
    )
    |> ignore

    app.MapPost("/auth/signout", Func<HttpContext, Task>(SessionAdapter.handleSignOut))
    |> ignore

    do! app.StartAsync()
    let client = app.GetTestClient()
    client.BaseAddress <- Uri "https://localhost"
    return new TestHostHandle(app, client, logs, fun () -> Volatile.Read(&hits))
}

let private configuredOptions (store: SessionStore) (clock: unit -> int64) : AdapterOptions = {
    AdapterConfig.defaults with
        Store = Some store
        SignIn =
            Some {
                Issuer = "https://idp.example"
                CallbackPath = "/auth/standin-signin"
            }
        IdleLimit = 600L
        AbsoluteLimit = 3600L
        Clock = clock
        Paths = [
            PathRule.allowAnonymous "/"
            PathRule.requireSession "/live"
            PathRule.requireSession "/form"
            PathRule.requireSession "/double-check"
            PathRule.requireSignedIn "/account"
        ]
        FormProtectedPaths = [ "/auth/signout"; "/form" ]
}

let private withCookie (cookieName: string) (cookieValue: string) (req: HttpRequestMessage) : HttpRequestMessage =
    req.Headers.Add("Cookie", sprintf "%s=%s" cookieName cookieValue)
    req

type private HostMvuPrincipal = MvuUser of string

type private HostWsAccess =
    | WsGranted of {| Id: string |}
    | WsDenied

[<Tests>]
let tests =
    testList "Fuaran.Identity.AspNetCore" [

        testCaseAsync
            "configuration classification: Configured, SessionsOnly, and Invalid defects stop startup before port bind"
        <| async {
            do!
                (task {
                    // 1. Configured
                    let store1 = createInstrumentedStore ()
                    let optsConfigured = configuredOptions store1.Store (fun () -> 1000L)

                    Expect.equal
                        (SessionAdapter.classifyConfig optsConfigured)
                        ConfigClassification.Configured
                        "classifies Configured"

                    use! configuredHost = startTestHost optsConfigured

                    Expect.isTrue
                        (configuredHost.AdapterLogs
                         |> List.exists (fun l -> l.Message.Contains "Configured"))
                        "startup log names Configured"

                    // 2. SessionsOnly: no sign-in declared; anonymous sessions work and every RequireSignedIn path is closed
                    let store2 = createInstrumentedStore ()

                    let preSeededId = SessionAdapter.mintSessionId ()

                    let preSeededSignedIn =
                        SessionRecord.issue
                            preSeededId
                            (Some {
                                Issuer = "https://idp.example"
                                Id = "preseeded"
                            })
                            SessionMethod.Oidc
                            5000L
                            600L
                            1000L

                    do! store2.Store.Put preSeededId preSeededSignedIn |> Async.StartAsTask

                    let optsSessionsOnly = {
                        optsConfigured with
                            Store = Some store2.Store
                            SignIn = Option.None
                    }

                    Expect.equal
                        (SessionAdapter.classifyConfig optsSessionsOnly)
                        ConfigClassification.SessionsOnly
                        "classifies SessionsOnly"

                    use! sessionsOnlyHost = startTestHost optsSessionsOnly

                    Expect.isTrue
                        (sessionsOnlyHost.AdapterLogs
                         |> List.exists (fun l -> l.Message.Contains "SessionsOnly"))
                        "startup log names SessionsOnly"

                    // Unauthenticated hit on RequireSignedIn under SessionsOnly -> 401
                    use! unauthProtected = sessionsOnlyHost.Client.GetAsync "/account"
                    do! assertOpaqueRefusal HttpStatusCode.Unauthorized [] unauthProtected

                    // Anonymous visitor gets a session on /, and hitting /account is closed (403)
                    use! anonPage = sessionsOnlyHost.Client.GetAsync "/"
                    Expect.equal anonPage.StatusCode HttpStatusCode.OK "anonymous page open in SessionsOnly"
                    let anonCookie = (parseSetCookie optsSessionsOnly.CookieName anonPage).Value

                    use reqAnonProtected =
                        new HttpRequestMessage(HttpMethod.Get, "/account")
                        |> withCookie optsSessionsOnly.CookieName anonCookie.Value

                    use! anonProtectedResp = sessionsOnlyHost.Client.SendAsync reqAnonProtected
                    do! assertOpaqueRefusal HttpStatusCode.Forbidden [ anonCookie.Value ] anonProtectedResp

                    // Even a pre-seeded signed-in session id is closed on RequireSignedIn under SessionsOnly
                    use reqPreSeeded =
                        new HttpRequestMessage(HttpMethod.Get, "/account")
                        |> withCookie optsSessionsOnly.CookieName (SessionId.value preSeededId)

                    use! preSeededResp = sessionsOnlyHost.Client.SendAsync reqPreSeeded
                    do! assertOpaqueRefusal HttpStatusCode.Forbidden [ SessionId.value preSeededId ] preSeededResp

                    // 3. Invalid / half-declared configuration stops startup before port bind and names every defect
                    let halfDeclaredOptions = {
                        AdapterConfig.defaults with
                            Store = Option.None
                            CookieName = ""
                            AntiForgeryFieldName = "   "
                            IdleLimit = 0L
                            AbsoluteLimit = -10L
                            Paths = [
                                PathRule.requireSignedIn "/account"
                                PathRule.allowAnonymous "missing-leading-slash"
                            ]
                            AllowedOrigins = [ "ftp://bad.example" ]
                            SignIn =
                                Some {
                                    Issuer = ""
                                    CallbackPath = "no-slash-callback"
                                }
                    }

                    match SessionAdapter.classifyConfig halfDeclaredOptions with
                    | ConfigClassification.Invalid defects ->
                        Expect.isGreaterThanOrEqual defects.Length 8 "collects every configuration defect in one pass"
                    | other -> failtestf "expected Invalid classification, got %A" other

                    let invalidLogs = ConcurrentQueue<LogEntry>()
                    let invalidBuilder = WebApplication.CreateBuilder()
                    invalidBuilder.WebHost.UseTestServer() |> ignore
                    invalidBuilder.Logging.ClearProviders() |> ignore

                    invalidBuilder.Logging.AddProvider(new MemoryLoggerProvider(invalidLogs))
                    |> ignore

                    invalidBuilder.Services.AddFuaranIdentitySessions(halfDeclaredOptions) |> ignore
                    use invalidApp = invalidBuilder.Build()

                    let mutable raisedMessage = Option.None

                    try
                        invalidApp.UseFuaranIdentitySessions() |> ignore
                        do! invalidApp.StartAsync()
                    with :? InvalidOperationException as ex ->
                        raisedMessage <- Some ex.Message

                    Expect.isTrue
                        raisedMessage.IsSome
                        "half-declared configuration throws InvalidOperationException before binding"

                    let errMsg = raisedMessage.Value
                    Expect.stringContains errMsg "CookieName" "exception names CookieName defect"
                    Expect.stringContains errMsg "AntiForgeryFieldName" "exception names AntiForgeryFieldName defect"
                    Expect.stringContains errMsg "IdleLimit" "exception names IdleLimit defect"
                    Expect.stringContains errMsg "AbsoluteLimit" "exception names AbsoluteLimit defect"
                    Expect.stringContains errMsg "Store" "exception names missing Store defect"
                    Expect.stringContains errMsg "missing-leading-slash" "exception names malformed path prefix defect"
                    Expect.stringContains errMsg "AllowedOrigins" "exception names malformed AllowedOrigins defect"
                    Expect.stringContains errMsg "SignIn.Issuer" "exception names missing SignIn.Issuer defect"

                    Expect.stringContains
                        errMsg
                        "SignIn.CallbackPath"
                        "exception names malformed SignIn.CallbackPath defect"

                    Expect.isTrue
                        (invalidLogs |> Seq.exists (fun l -> l.Message.Contains "Invalid"))
                        "startup log names Invalid before refusing startup"

                    // Also verify IdleLimit > AbsoluteLimit and duplicate path prefix detection
                    let invertedLimits = {
                        optsConfigured with
                            IdleLimit = 5000L
                            AbsoluteLimit = 1000L
                            Paths = [ PathRule.allowAnonymous "/app"; PathRule.requireSignedIn "/app/" ]
                    }

                    match SessionAdapter.classifyConfig invertedLimits with
                    | ConfigClassification.Invalid defects ->
                        Expect.isTrue
                            (defects |> List.exists (fun d -> d.Contains "must not exceed AbsoluteLimit"))
                            "detects IdleLimit > AbsoluteLimit"

                        Expect.isTrue
                            (defects |> List.exists (fun d -> d.Contains "duplicate prefix"))
                            "detects duplicate normalized path prefix"
                    | other -> failtestf "expected Invalid for inverted limits, got %A" other
                })
                |> Async.AwaitTask
        }

        testCaseAsync "anonymous visitor end to end, cookie attributes, and localhost HTTP acceptance"
        <| async {
            do!
                (task {
                    let store = createInstrumentedStore ()
                    let opts = configuredOptions store.Store (fun () -> 1000L)
                    use! host = startTestHost opts

                    // First visit: no cookie -> issued fresh anonymous session with normative cookie attributes
                    use! firstResp = host.Client.GetAsync "/"
                    Expect.equal firstResp.StatusCode HttpStatusCode.OK "first GET / succeeds"
                    let cookieOpt = parseSetCookie opts.CookieName firstResp
                    Expect.isTrue cookieOpt.IsSome "first GET / sets session cookie"
                    let cookie = cookieOpt.Value
                    assertCookieAttributes "anonymous session cookie" cookie

                    let parsedId = SessionId.tryCreate cookie.Value
                    Expect.isTrue parsedId.IsSome "minted cookie value is a valid SessionId"

                    Expect.isGreaterThanOrEqual
                        cookie.Value.Length
                        43
                        "minted session id carries 256 bits of Base64url entropy"

                    let! firstBody = firstResp.Content.ReadAsStringAsync()
                    let firstParts = firstBody.Split '|'
                    let expectedAnonPrincipal = "anon:" + cookie.Value
                    let csrfToken = firstParts.[1]
                    Expect.equal firstParts.[0] expectedAnonPrincipal "page sees anon:<id> principal"
                    Expect.isGreaterThanOrEqual csrfToken.Length 43 "page receives non-empty per-session CSRF token"

                    // Second visit over plain http://localhost (Spike 7 localhost HTTP check) keeps same session without re-issuing cookie
                    use plainHttpReq =
                        new HttpRequestMessage(HttpMethod.Get, "http://localhost/live/stream")
                        |> withCookie opts.CookieName cookie.Value

                    use! streamResp = host.Client.SendAsync plainHttpReq

                    Expect.equal
                        streamResp.StatusCode
                        HttpStatusCode.OK
                        "RequireSession stream admits existing anonymous session"

                    Expect.isTrue
                        (parseSetCookie opts.CookieName streamResp).IsNone
                        "existing valid session does not re-mint cookie"

                    let! streamPrincipal = streamResp.Content.ReadAsStringAsync()
                    Expect.equal streamPrincipal expectedAnonPrincipal "stream sees identical anon:<id> principal"

                    // Same-origin non-form event POST passes without any form body or custom browser-shim header
                    use eventReq =
                        new HttpRequestMessage(HttpMethod.Post, "http://localhost/live/event")
                        |> withCookie opts.CookieName cookie.Value

                    eventReq.Headers.Add("Origin", "http://localhost")
                    eventReq.Headers.Add("Sec-Fetch-Site", "same-origin")
                    eventReq.Content <- new StringContent("{\"kind\":\"click\"}", Encoding.UTF8, "application/json")

                    use! eventResp = host.Client.SendAsync eventReq
                    Expect.equal eventResp.StatusCode HttpStatusCode.NoContent "same-origin JSON event POST succeeds"

                    // Form POST carrying session's anti-forgery field succeeds
                    use formReq =
                        new HttpRequestMessage(HttpMethod.Post, "/form/submit")
                        |> withCookie opts.CookieName cookie.Value

                    formReq.Headers.Add("Origin", "https://localhost")
                    formReq.Content <- new FormUrlEncodedContent([ KeyValuePair(opts.AntiForgeryFieldName, csrfToken) ])

                    use! formResp = host.Client.SendAsync formReq
                    Expect.equal formResp.StatusCode HttpStatusCode.OK "valid form POST succeeds"
                    let! formPrincipal = formResp.Content.ReadAsStringAsync()
                    Expect.equal formPrincipal expectedAnonPrincipal "form handler sees identical anon:<id> principal"

                    // Anonymous visitor hitting RequireSignedIn path (/account) is refused 403 without reaching handler
                    let hitsBefore = host.DownstreamHits

                    use accountReq =
                        new HttpRequestMessage(HttpMethod.Get, "/account")
                        |> withCookie opts.CookieName cookie.Value

                    use! accountResp = host.Client.SendAsync accountReq
                    do! assertOpaqueRefusal HttpStatusCode.Forbidden [ cookie.Value ] accountResp

                    Expect.equal
                        host.DownstreamHits
                        hitsBefore
                        "refused anonymous hit on /account never reaches downstream handler"
                })
                |> Async.AwaitTask
        }

        testCaseAsync "two visitors are kept strictly apart across principals, tokens, and session lifecycles"
        <| async {
            do!
                (task {
                    let store = createInstrumentedStore ()
                    let opts = configuredOptions store.Store (fun () -> 1000L)
                    use! host = startTestHost opts

                    use! respA = host.Client.GetAsync "/"
                    use! respB = host.Client.GetAsync "/"
                    let cookieA = (parseSetCookie opts.CookieName respA).Value.Value
                    let cookieB = (parseSetCookie opts.CookieName respB).Value.Value
                    Expect.notEqual cookieA cookieB "two visitors receive distinct session identifiers"

                    let! bodyA = respA.Content.ReadAsStringAsync()
                    let! bodyB = respB.Content.ReadAsStringAsync()
                    let partsA = bodyA.Split '|'
                    let partsB = bodyB.Split '|'
                    let principalA, csrfA = partsA.[0], partsA.[1]
                    let principalB, csrfB = partsB.[0], partsB.[1]

                    Expect.notEqual principalA principalB "two visitors have distinct anon:<id> principals"
                    Expect.notEqual csrfA csrfB "two visitors have distinct anti-forgery tokens"

                    // Visitor A's CSRF token presented with Visitor B's session cookie is refused 403
                    use crossTokenReq =
                        new HttpRequestMessage(HttpMethod.Post, "/form/submit")
                        |> withCookie opts.CookieName cookieB

                    crossTokenReq.Headers.Add("Origin", "https://localhost")

                    crossTokenReq.Content <-
                        new FormUrlEncodedContent([ KeyValuePair(opts.AntiForgeryFieldName, csrfA) ])

                    use! crossTokenResp = host.Client.SendAsync crossTokenReq
                    do! assertOpaqueRefusal HttpStatusCode.Forbidden [ cookieA; cookieB; csrfA; csrfB ] crossTokenResp

                    // Signing Visitor A out revokes A while Visitor B continues unaffected
                    use signOutA =
                        new HttpRequestMessage(HttpMethod.Post, "/auth/signout")
                        |> withCookie opts.CookieName cookieA

                    signOutA.Headers.Add("Origin", "https://localhost")
                    signOutA.Content <- new FormUrlEncodedContent([ KeyValuePair(opts.AntiForgeryFieldName, csrfA) ])

                    use! signOutAResp = host.Client.SendAsync signOutA
                    Expect.equal signOutAResp.StatusCode HttpStatusCode.NoContent "Visitor A signs out cleanly"

                    use checkB =
                        new HttpRequestMessage(HttpMethod.Get, "/live/stream")
                        |> withCookie opts.CookieName cookieB

                    use! checkBResp = host.Client.SendAsync checkB

                    Expect.equal
                        checkBResp.StatusCode
                        HttpStatusCode.OK
                        "Visitor B session remains active after Visitor A signs out"

                    let! bPrincipalNow = checkBResp.Content.ReadAsStringAsync()
                    Expect.equal bPrincipalNow principalB "Visitor B principal unchanged"
                })
                |> Async.AwaitTask
        }

        testCaseAsync
            "old session id is dead immediately after stand-in sign-in, and sign-out revokes and clears cookie"
        <| async {
            do!
                (task {
                    let store = createInstrumentedStore ()
                    let opts = configuredOptions store.Store (fun () -> 2000L)
                    use! host = startTestHost opts

                    // 1. Visitor starts anonymous
                    use! anonResp = host.Client.GetAsync "/"
                    let oldCookie = (parseSetCookie opts.CookieName anonResp).Value.Value

                    // 2. Visitor signs in through stand-in endpoint
                    use signInReq =
                        new HttpRequestMessage(HttpMethod.Post, "/auth/standin-signin?user=alice")
                        |> withCookie opts.CookieName oldCookie

                    signInReq.Headers.Add("Origin", "https://localhost")
                    use! signInResp = host.Client.SendAsync signInReq
                    Expect.equal signInResp.StatusCode HttpStatusCode.OK "stand-in sign-in succeeds"

                    let newCookieParsed = (parseSetCookie opts.CookieName signInResp).Value
                    assertCookieAttributes "signed-in session cookie" newCookieParsed
                    let newCookie = newCookieParsed.Value
                    Expect.notEqual newCookie oldCookie "sign-in issues a new cryptographic session identifier"

                    let! signInBody = signInResp.Content.ReadAsStringAsync()
                    let signInParts = signInBody.Split '|'

                    let expectedSubjectPrincipal =
                        Subject.format {
                            Issuer = "https://idp.example"
                            Id = "alice"
                        }

                    let newCsrf = signInParts.[1]

                    Expect.equal
                        signInParts.[0]
                        expectedSubjectPrincipal
                        "HttpContext.Items reflects signed-in Subject in the same response"

                    // Stored record for new id records Replaced = Some oldId, and oldId is gone from store
                    let! oldRecord = store.Store.Find(SessionId oldCookie) |> Async.StartAsTask
                    let! newRecord = store.Store.Find(SessionId newCookie) |> Async.StartAsTask
                    Expect.isTrue oldRecord.IsNone "old session record is removed from SessionStore"

                    Expect.equal
                        newRecord.Value.Replaced
                        (Some(SessionId oldCookie))
                        "new SessionRecord records Replaced = Some oldId"

                    // 3. Old session id is dead on RequireSignedIn, RequireSession, and AllowAnonymousSession
                    use oldProtectedReq =
                        new HttpRequestMessage(HttpMethod.Get, "/account")
                        |> withCookie opts.CookieName oldCookie

                    use! oldProtectedResp = host.Client.SendAsync oldProtectedReq
                    do! assertOpaqueRefusal HttpStatusCode.Unauthorized [ oldCookie; newCookie ] oldProtectedResp

                    use oldStreamReq =
                        new HttpRequestMessage(HttpMethod.Get, "/live/stream")
                        |> withCookie opts.CookieName oldCookie

                    use! oldStreamResp = host.Client.SendAsync oldStreamReq
                    do! assertOpaqueRefusal HttpStatusCode.Unauthorized [ oldCookie; newCookie ] oldStreamResp

                    // Presenting old dead id on AllowAnonymousSession navigation issues a brand-new anonymous session (Spike 7 D4)
                    use oldPageReq =
                        new HttpRequestMessage(HttpMethod.Get, "/")
                        |> withCookie opts.CookieName oldCookie

                    use! oldPageResp = host.Client.SendAsync oldPageReq

                    Expect.equal
                        oldPageResp.StatusCode
                        HttpStatusCode.OK
                        "GET / with dead old id issues fresh anonymous session"

                    let freshAnonCookie = (parseSetCookie opts.CookieName oldPageResp).Value.Value
                    Expect.notEqual freshAnonCookie oldCookie "fresh anonymous id differs from dead old id"
                    Expect.notEqual freshAnonCookie newCookie "fresh anonymous id differs from signed-in id"
                    let! oldPageBody = oldPageResp.Content.ReadAsStringAsync()

                    Expect.isTrue
                        (oldPageBody.StartsWith("anon:", StringComparison.Ordinal))
                        "old id never admits the signed-in subject"

                    // 4. New session id accesses /account cleanly
                    use accountReq =
                        new HttpRequestMessage(HttpMethod.Get, "/account")
                        |> withCookie opts.CookieName newCookie

                    use! accountResp = host.Client.SendAsync accountReq

                    Expect.equal
                        accountResp.StatusCode
                        HttpStatusCode.OK
                        "signed-in session accesses RequireSignedIn /account"

                    let! accountBody = accountResp.Content.ReadAsStringAsync()

                    Expect.equal
                        accountBody
                        (sprintf "%s|%s" expectedSubjectPrincipal expectedSubjectPrincipal)
                        "/account sees Subject"

                    // 5. Sign-out revokes the record and clears the cookie
                    use signOutReq =
                        new HttpRequestMessage(HttpMethod.Post, "/auth/signout")
                        |> withCookie opts.CookieName newCookie

                    signOutReq.Headers.Add("Origin", "https://localhost")

                    signOutReq.Content <-
                        new FormUrlEncodedContent([ KeyValuePair(opts.AntiForgeryFieldName, newCsrf) ])

                    use! signOutResp = host.Client.SendAsync signOutReq
                    Expect.equal signOutResp.StatusCode HttpStatusCode.NoContent "sign-out returns 204"
                    let clearedCookie = (parseSetCookie opts.CookieName signOutResp).Value
                    assertCookieAttributes "cleared sign-out cookie" clearedCookie
                    Expect.equal clearedCookie.Value "" "cleared cookie sets empty value"

                    let! revokedRecord = store.Store.Find(SessionId newCookie) |> Async.StartAsTask
                    Expect.isTrue revokedRecord.Value.Revoked "sign-out marks stored SessionRecord as Revoked"

                    // Replaying the revoked session id is refused 401
                    use replayReq =
                        new HttpRequestMessage(HttpMethod.Get, "/account")
                        |> withCookie opts.CookieName newCookie

                    use! replayResp = host.Client.SendAsync replayReq
                    do! assertOpaqueRefusal HttpStatusCode.Unauthorized [ newCookie ] replayResp
                })
                |> Async.AwaitTask
        }

        testCaseAsync "idle limit and absolute limit each refuse at their exact boundary on a test-controlled clock"
        <| async {
            do!
                (task {
                    let mutable now = 1000L
                    let store = createInstrumentedStore ()
                    let opts = configuredOptions store.Store (fun () -> Volatile.Read(&now))
                    use! host = startTestHost opts

                    // Part A: Idle limit boundary (IdleLimit = 600, AbsoluteLimit = 3600)
                    use! issuedIdleResp = host.Client.GetAsync "/"
                    let idleCookie = (parseSetCookie opts.CookieName issuedIdleResp).Value.Value

                    // At 1599 (1000 + 600 - 1): 1 tick before idle boundary -> admitted, LastUsedAt moves to 1599
                    Interlocked.Exchange(&now, 1599L) |> ignore

                    use reqBeforeIdle =
                        new HttpRequestMessage(HttpMethod.Get, "/live/stream")
                        |> withCookie opts.CookieName idleCookie

                    use! respBeforeIdle = host.Client.SendAsync reqBeforeIdle
                    Expect.equal respBeforeIdle.StatusCode HttpStatusCode.OK "admitted at LastUsedAt + IdleLimit - 1"

                    // At 2198 (1599 + 600 - 1): still 1 tick before updated idle boundary -> admitted, LastUsedAt moves to 2198
                    Interlocked.Exchange(&now, 2198L) |> ignore

                    use reqExtendedIdle =
                        new HttpRequestMessage(HttpMethod.Get, "/live/stream")
                        |> withCookie opts.CookieName idleCookie

                    use! respExtendedIdle = host.Client.SendAsync reqExtendedIdle

                    Expect.equal
                        respExtendedIdle.StatusCode
                        HttpStatusCode.OK
                        "recordUse advances LastUsedAt within absolute window"

                    // At exact idle boundary 2798 (2198 + 600): refused 401
                    Interlocked.Exchange(&now, 2798L) |> ignore

                    use reqAtIdleBoundary =
                        new HttpRequestMessage(HttpMethod.Get, "/live/stream")
                        |> withCookie opts.CookieName idleCookie

                    use! respAtIdleBoundary = host.Client.SendAsync reqAtIdleBoundary
                    do! assertOpaqueRefusal HttpStatusCode.Unauthorized [ idleCookie ] respAtIdleBoundary

                    Expect.isTrue
                        (host.AdapterLogs |> List.exists (fun l -> l.Message.Contains "idle session"))
                        "host log records idle session refusal"

                    // Part B: Absolute limit boundary (IssuedAt = 10_000, ExpiresAt = 13_600, used every 500 ticks so never idle)
                    Interlocked.Exchange(&now, 10_000L) |> ignore

                    use signInReq =
                        new HttpRequestMessage(HttpMethod.Post, "/auth/standin-signin?user=bob")

                    signInReq.Headers.Add("Origin", "https://localhost")
                    use! signInResp = host.Client.SendAsync signInReq
                    let absCookie = (parseSetCookie opts.CookieName signInResp).Value.Value

                    for tick in [ 10_500L; 11_000L; 11_500L; 12_000L; 12_500L; 13_000L; 13_500L; 13_599L ] do
                        Interlocked.Exchange(&now, tick) |> ignore

                        use keepAliveReq =
                            new HttpRequestMessage(HttpMethod.Get, "/account")
                            |> withCookie opts.CookieName absCookie

                        use! keepAliveResp = host.Client.SendAsync keepAliveReq

                        Expect.equal
                            keepAliveResp.StatusCode
                            HttpStatusCode.OK
                            (sprintf "admitted before ExpiresAt at tick %d" tick)

                    // At exact absolute boundary 13_600 (1 tick after LastUsedAt = 13_599): refused 401 as expired
                    Interlocked.Exchange(&now, 13_600L) |> ignore

                    use reqAtAbsBoundary =
                        new HttpRequestMessage(HttpMethod.Get, "/account")
                        |> withCookie opts.CookieName absCookie

                    use! respAtAbsBoundary = host.Client.SendAsync reqAtAbsBoundary
                    do! assertOpaqueRefusal HttpStatusCode.Unauthorized [ absCookie ] respAtAbsBoundary

                    Expect.isTrue
                        (host.AdapterLogs |> List.exists (fun l -> l.Message.Contains "expired session"))
                        "host log records expired session refusal at exact ExpiresAt boundary"
                })
                |> Async.AwaitTask
        }

        testCaseAsync "forged sign-out and cross-site state-changing posts are refused 403 while preserving the session"
        <| async {
            do!
                (task {
                    let store = createInstrumentedStore ()

                    let opts = {
                        configuredOptions store.Store (fun () -> 3000L) with
                            AllowedOrigins = [ "https://trusted.example:8443" ]
                    }

                    use! host = startTestHost opts

                    use signInReq =
                        new HttpRequestMessage(HttpMethod.Post, "/auth/standin-signin?user=carol")

                    signInReq.Headers.Add("Origin", "https://localhost")
                    use! signInResp = host.Client.SendAsync signInReq
                    let sessionCookie = (parseSetCookie opts.CookieName signInResp).Value.Value
                    let! signInBody = signInResp.Content.ReadAsStringAsync()
                    let validCsrf = (signInBody.Split '|').[1]

                    // 1. Forged sign-out: wrong anti-forgery token
                    use wrongTokenSignOut =
                        new HttpRequestMessage(HttpMethod.Post, "/auth/signout")
                        |> withCookie opts.CookieName sessionCookie

                    wrongTokenSignOut.Headers.Add("Origin", "https://localhost")

                    wrongTokenSignOut.Content <-
                        new FormUrlEncodedContent(
                            [ KeyValuePair(opts.AntiForgeryFieldName, "forged-wrong-token-value") ]
                        )

                    use! wrongTokenResp = host.Client.SendAsync wrongTokenSignOut

                    do!
                        assertOpaqueRefusal
                            HttpStatusCode.Forbidden
                            [ sessionCookie; validCsrf; "forged-wrong-token-value" ]
                            wrongTokenResp

                    // 2. Forged sign-out: missing anti-forgery field
                    use missingTokenSignOut =
                        new HttpRequestMessage(HttpMethod.Post, "/auth/signout")
                        |> withCookie opts.CookieName sessionCookie

                    missingTokenSignOut.Headers.Add("Origin", "https://localhost")
                    missingTokenSignOut.Content <- new FormUrlEncodedContent([ KeyValuePair("other_field", "1") ])

                    use! missingTokenResp = host.Client.SendAsync missingTokenSignOut
                    do! assertOpaqueRefusal HttpStatusCode.Forbidden [ sessionCookie; validCsrf ] missingTokenResp

                    // 3. Forged sign-out: text/plain enctype bypass attempt on FormProtectedPaths
                    use textPlainSignOut =
                        new HttpRequestMessage(HttpMethod.Post, "/auth/signout")
                        |> withCookie opts.CookieName sessionCookie

                    textPlainSignOut.Headers.Add("Origin", "https://localhost")

                    textPlainSignOut.Content <-
                        new StringContent(
                            sprintf "%s=%s" opts.AntiForgeryFieldName validCsrf,
                            Encoding.UTF8,
                            "text/plain"
                        )

                    use! textPlainResp = host.Client.SendAsync textPlainSignOut
                    do! assertOpaqueRefusal HttpStatusCode.Forbidden [ sessionCookie; validCsrf ] textPlainResp

                    // 4. Forged sign-out: right token, cross-site Origin
                    use crossOriginSignOut =
                        new HttpRequestMessage(HttpMethod.Post, "/auth/signout")
                        |> withCookie opts.CookieName sessionCookie

                    crossOriginSignOut.Headers.Add("Origin", "https://evil.example")

                    crossOriginSignOut.Content <-
                        new FormUrlEncodedContent([ KeyValuePair(opts.AntiForgeryFieldName, validCsrf) ])

                    use! crossOriginSignOutResp = host.Client.SendAsync crossOriginSignOut
                    do! assertOpaqueRefusal HttpStatusCode.Forbidden [ sessionCookie; validCsrf ] crossOriginSignOutResp

                    // 5. Forged sign-out: right token, Sec-Fetch-Site: cross-site
                    use crossFetchSignOut =
                        new HttpRequestMessage(HttpMethod.Post, "/auth/signout")
                        |> withCookie opts.CookieName sessionCookie

                    crossFetchSignOut.Headers.Add("Sec-Fetch-Site", "cross-site")

                    crossFetchSignOut.Content <-
                        new FormUrlEncodedContent([ KeyValuePair(opts.AntiForgeryFieldName, validCsrf) ])

                    use! crossFetchSignOutResp = host.Client.SendAsync crossFetchSignOut
                    do! assertOpaqueRefusal HttpStatusCode.Forbidden [ sessionCookie; validCsrf ] crossFetchSignOutResp

                    // 6. Cross-site non-form event POSTs (Origin mismatch, Origin: null, Sec-Fetch-Site: Cross-Site)
                    let hitsBefore = host.DownstreamHits

                    for (hdrName, hdrVal) in
                        [
                            "Origin", "https://evil.example"
                            "Origin", "null"
                            "Sec-Fetch-Site", "Cross-Site"
                        ] do
                        use crossPost =
                            new HttpRequestMessage(HttpMethod.Post, "/live/event")
                            |> withCookie opts.CookieName sessionCookie

                        crossPost.Headers.Add(hdrName, hdrVal)
                        crossPost.Content <- new StringContent("{}", Encoding.UTF8, "application/json")
                        use! crossPostResp = host.Client.SendAsync crossPost
                        do! assertOpaqueRefusal HttpStatusCode.Forbidden [ sessionCookie ] crossPostResp

                    Expect.equal host.DownstreamHits hitsBefore "cross-site POSTs never reach downstream handler"

                    // 7. Explicitly configured AllowedOrigins passes
                    use allowedOriginPost =
                        new HttpRequestMessage(HttpMethod.Post, "/live/event")
                        |> withCookie opts.CookieName sessionCookie

                    allowedOriginPost.Headers.Add("Origin", "https://trusted.example:8443")
                    allowedOriginPost.Headers.Add("Sec-Fetch-Site", "same-site")
                    allowedOriginPost.Content <- new StringContent("{}", Encoding.UTF8, "application/json")
                    use! allowedOriginResp = host.Client.SendAsync allowedOriginPost

                    Expect.equal
                        allowedOriginResp.StatusCode
                        HttpStatusCode.NoContent
                        "configured AllowedOrigins entry is admitted"

                    // 8. Carol's session is still alive after all forged sign-out attempts
                    use stillAliveReq =
                        new HttpRequestMessage(HttpMethod.Get, "/account")
                        |> withCookie opts.CookieName sessionCookie

                    use! stillAliveResp = host.Client.SendAsync stillAliveReq

                    Expect.equal
                        stillAliveResp.StatusCode
                        HttpStatusCode.OK
                        "session survives forged sign-out and cross-site attempts"
                })
                |> Async.AwaitTask
        }

        testCaseAsync "malformed cookie, no cookie, and guessed unknown cookie answer opaque 401 with zero leaked bytes"
        <| async {
            do!
                (task {
                    let store = createInstrumentedStore ()
                    let opts = configuredOptions store.Store (fun () -> 4000L)
                    use! host = startTestHost opts
                    let hitsBefore = host.DownstreamHits

                    // 1. Malformed cookies on AllowAnonymousSession (/), RequireSession (/live/stream), and RequireSignedIn (/account)
                    for path in [ "/"; "/live/stream"; "/account" ] do
                        for badCookie in [ "bad!cookie$syntax"; "" ] do
                            use req =
                                new HttpRequestMessage(HttpMethod.Get, path)
                                |> withCookie opts.CookieName badCookie

                            use! resp = host.Client.SendAsync req
                            do! assertOpaqueRefusal HttpStatusCode.Unauthorized [ badCookie ] resp

                    // 2. No cookie on RequireSession (/live/stream), RequireSignedIn (/account), and state-changing POST on /
                    for (method, path) in
                        [
                            HttpMethod.Get, "/live/stream"
                            HttpMethod.Get, "/account"
                            HttpMethod.Post, "/"
                        ] do
                        use req = new HttpRequestMessage(method, path)
                        use! resp = host.Client.SendAsync req
                        do! assertOpaqueRefusal HttpStatusCode.Unauthorized [] resp

                    // 3. Guessed well-formed unknown session id echoes neither reason nor guessed identifier
                    let guessedId = "guessed-session-identifier-probe-987654321"

                    use guessedReq =
                        new HttpRequestMessage(HttpMethod.Get, "/account")
                        |> withCookie opts.CookieName guessedId

                    use! guessedResp = host.Client.SendAsync guessedReq
                    do! assertOpaqueRefusal HttpStatusCode.Unauthorized [ guessedId ] guessedResp

                    Expect.equal
                        host.DownstreamHits
                        hitsBefore
                        "refused malformed, missing, and unknown requests never reach handlers"

                    Expect.isTrue
                        (host.AdapterLogs
                         |> List.exists (fun l -> l.Message.Contains "malformed session credential"))
                        "host log records malformed session credential"

                    Expect.isTrue
                        (host.AdapterLogs
                         |> List.exists (fun l -> l.Message.Contains "no session credential presented"))
                        "host log records missing session credential"

                    Expect.isTrue
                        (host.AdapterLogs
                         |> List.exists (fun l -> l.Message.Contains "unknown session identifier"))
                        "host log records unknown session identifier"
                })
                |> Async.AwaitTask
        }

        testCaseAsync "one lookup for a request that asks twice"
        <| async {
            do!
                (task {
                    let store = createInstrumentedStore ()
                    let opts = configuredOptions store.Store (fun () -> 5000L)
                    use! host = startTestHost opts

                    // Issue a session first
                    use! initResp = host.Client.GetAsync "/"
                    let cookieVal = (parseSetCookie opts.CookieName initResp).Value.Value

                    // Case 1: Middleware checks in front AND endpoint calls decide / resolvePrincipal / trySubject / antiForgeryToken
                    store.ResetCounts()

                    use guardedReq =
                        new HttpRequestMessage(HttpMethod.Get, "/double-check")
                        |> withCookie opts.CookieName cookieVal

                    use! guardedResp = host.Client.SendAsync guardedReq
                    Expect.equal guardedResp.StatusCode HttpStatusCode.OK "/double-check succeeds"

                    Expect.equal
                        (store.FindCount())
                        1
                        "one lookup for a guarded request whose middleware and handler both ask"

                    Expect.equal (store.PutCount()) 1 "recordUse persists once for the request"

                    // Case 2: Truly unguarded route (outside configured Paths) calling SessionAdapter.decide twice directly
                    let unguardedOpts = {
                        opts with
                            Paths = [ PathRule.allowAnonymous "/app" ]
                    }

                    use! unguardedHost = startTestHost unguardedOpts
                    store.ResetCounts()

                    use unguardedReq =
                        new HttpRequestMessage(HttpMethod.Get, "/unguarded/twice")
                        |> withCookie opts.CookieName cookieVal

                    use! unguardedResp = unguardedHost.Client.SendAsync unguardedReq
                    Expect.equal unguardedResp.StatusCode HttpStatusCode.OK "/unguarded/twice succeeds"
                    Expect.equal (store.FindCount()) 1 "one lookup for an unguarded request that asks twice"
                })
                |> Async.AwaitTask
        }

        testCaseAsync "four host seams receive canonical projections for signed-in, anonymous, and refused requests"
        <| async {
            do!
                (task {
                    let store = createInstrumentedStore ()
                    let mutable capturedSeams = []

                    let builder = WebApplication.CreateBuilder()
                    builder.WebHost.UseTestServer() |> ignore
                    builder.Logging.ClearProviders() |> ignore

                    let seamOpts = {
                        configuredOptions store.Store (fun () -> 6000L) with
                            Paths = [ PathRule.allowAnonymous "/app"; PathRule.requireSignedIn "/account" ]
                    }

                    builder.Services.AddFuaranIdentitySessions(seamOpts) |> ignore

                    use app = builder.Build()
                    app.UseFuaranIdentitySessions() |> ignore

                    app.MapGet(
                        "/app",
                        Func<HttpContext, Task>(fun ctx -> ctx.Response.WriteAsync(SessionAdapter.resolvePrincipal ctx))
                    )
                    |> ignore

                    app.MapPost(
                        "/auth/standin-signin",
                        Func<HttpContext, Task>(fun ctx ->
                            task {
                                let subject = {
                                    Issuer = "https://idp.example"
                                    Id = "dana"
                                }

                                let! _ = SessionAdapter.signIn subject SessionMethod.Oidc ctx
                                do! ctx.Response.WriteAsync(SessionAdapter.resolvePrincipal ctx)
                            }
                            :> Task)
                    )
                    |> ignore

                    // Unguarded inspection route exercising all four 1-line seam projections across every Decision state
                    app.MapGet(
                        "/seams/inspect",
                        Func<HttpContext, Task>(fun ctx ->
                            let serverDriven: string = SessionAdapter.resolvePrincipal ctx
                            let remoteMvu = SessionAdapter.tryPrincipalString ctx |> Option.map MvuUser
                            let rpcPrincipal: Decision = SessionAdapter.decide ctx

                            let wsAccess =
                                SessionAdapter.tryPrincipalString ctx
                                |> Option.map (fun id -> WsGranted {| Id = id |})
                                |> Option.defaultValue WsDenied

                            capturedSeams <- [ (serverDriven, remoteMvu, rpcPrincipal, wsAccess) ]
                            ctx.Response.StatusCode <- StatusCodes.Status200OK
                            Task.CompletedTask)
                    )
                    |> ignore

                    do! app.StartAsync()
                    use client = app.GetTestClient()
                    client.BaseAddress <- Uri "https://localhost"

                    // 1. Refused request (no cookie)
                    use! _ = client.GetAsync "/seams/inspect"
                    let (sdRefused, mvuRefused, rpcRefused, wsRefused) = capturedSeams.Head
                    Expect.equal sdRefused "" "server-driven resolver receives empty string when refused"
                    Expect.equal mvuRefused Option.None "remote MVU receives None when refused"

                    Expect.equal
                        rpcRefused
                        (Decision.Refused Refusal.NonePresented)
                        "RPC host receives Refused Decision"

                    Expect.equal wsRefused WsDenied "WebSocket transport receives Denied when refused"

                    // 2. Anonymous visitor session
                    use! anonResp = client.GetAsync "/app"
                    let anonCookie = (parseSetCookie "fuaran-session" anonResp).Value.Value
                    let expectedAnon = "anon:" + anonCookie

                    use anonInspect =
                        new HttpRequestMessage(HttpMethod.Get, "/seams/inspect")
                        |> withCookie "fuaran-session" anonCookie

                    use! _ = client.SendAsync anonInspect
                    let (sdAnon, mvuAnon, rpcAnon, wsAnon) = capturedSeams.Head
                    Expect.equal sdAnon expectedAnon "server-driven resolver receives anon:<id>"
                    Expect.equal mvuAnon (Some(MvuUser expectedAnon)) "remote MVU receives Some(User anon:<id>)"

                    Expect.equal
                        rpcAnon
                        (Decision.Anonymous(SessionId anonCookie))
                        "RPC host receives Decision.Anonymous"

                    Expect.equal
                        wsAnon
                        (WsGranted {| Id = expectedAnon |})
                        "WebSocket transport receives Granted anon:<id>"

                    // 3. Signed-in subject
                    use signInReq = new HttpRequestMessage(HttpMethod.Post, "/auth/standin-signin")
                    signInReq.Headers.Add("Origin", "https://localhost")
                    use! signInResp = client.SendAsync signInReq
                    let signedInCookie = (parseSetCookie "fuaran-session" signInResp).Value.Value

                    let expectedSubject = {
                        Issuer = "https://idp.example"
                        Id = "dana"
                    }

                    let expectedSubjectStr = Subject.format expectedSubject

                    use signedInInspect =
                        new HttpRequestMessage(HttpMethod.Get, "/seams/inspect")
                        |> withCookie "fuaran-session" signedInCookie

                    use! _ = client.SendAsync signedInInspect
                    let (sdSub, mvuSub, rpcSub, wsSub) = capturedSeams.Head
                    Expect.equal sdSub expectedSubjectStr "server-driven resolver receives canonical subject string"
                    Expect.equal mvuSub (Some(MvuUser expectedSubjectStr)) "remote MVU receives Some(User <subject>)"
                    Expect.equal rpcSub (Decision.Admitted expectedSubject) "RPC host receives Decision.Admitted"

                    Expect.equal
                        wsSub
                        (WsGranted {| Id = expectedSubjectStr |})
                        "WebSocket transport receives Granted <subject>"

                    Expect.notEqual sdAnon sdSub "anonymous and subject principal strings never collide"

                    do! app.StopAsync()
                })
                |> Async.AwaitTask
        }

        testCaseAsync
            "longest segment prefix wins over root rule, callback login CSRF is refused 403, and public union/record surface is pinned"
        <| async {
            do!
                (task {
                    let unionCases (t: Type) =
                        Microsoft.FSharp.Reflection.FSharpType.GetUnionCases t
                        |> Array.map _.Name
                        |> List.ofArray

                    let recordFields (t: Type) =
                        Microsoft.FSharp.Reflection.FSharpType.GetRecordFields t
                        |> Array.map _.Name
                        |> List.ofArray

                    Expect.equal
                        (unionCases typeof<PathAccess>)
                        [ "AllowAnonymousSession"; "RequireSession"; "RequireSignedIn" ]
                        "PathAccess closed cases"

                    Expect.equal
                        (unionCases typeof<ConfigClassification>)
                        [ "Configured"; "SessionsOnly"; "Invalid" ]
                        "ConfigClassification closed cases"

                    Expect.equal (recordFields typeof<PathRule>) [ "Prefix"; "Access" ] "PathRule fields"

                    Expect.equal
                        (recordFields typeof<SignInOptions>)
                        [ "Issuer"; "CallbackPath" ]
                        "SignInOptions fields"

                    Expect.equal
                        (recordFields typeof<SessionReplacement>)
                        [ "EndedSessionId"; "StartedSessionId" ]
                        "SessionReplacement fields"

                    Expect.equal
                        (recordFields typeof<AdapterOptions>)
                        [
                            "Store"
                            "SignIn"
                            "CookieName"
                            "AntiForgeryFieldName"
                            "IdleLimit"
                            "AbsoluteLimit"
                            "Clock"
                            "Paths"
                            "FormProtectedPaths"
                            "AllowedOrigins"
                            "CsrfSecret"
                            "Connections"
                            "OnSessionReplaced"
                        ]
                        "AdapterOptions fields"

                    let store = createInstrumentedStore ()
                    let opts = configuredOptions store.Store (fun () -> 7000L)
                    use! host = startTestHost opts

                    // Root "/" is listed BEFORE "/account" in configuredOptions: "/account/profile" must still hit RequireSignedIn,
                    // while "/accountant" (not a segment child of "/account") falls under "/" (AllowAnonymousSession)
                    use! unauthChild = host.Client.GetAsync "/account/profile"
                    do! assertOpaqueRefusal HttpStatusCode.Unauthorized [] unauthChild

                    use! nonSegmentSibling = host.Client.GetAsync "/accountant"
                    // /accountant is unmapped in routing (404), proving middleware admitted it as AllowAnonymousSession and issued cookie!
                    Expect.equal
                        nonSegmentSibling.StatusCode
                        HttpStatusCode.NotFound
                        "non-segment sibling passes middleware to router"

                    Expect.isTrue
                        (parseSetCookie opts.CookieName nonSegmentSibling).IsSome
                        "AllowAnonymousSession issued session cookie on /accountant"

                    // Cross-site POST to SignIn.CallbackPath (Login CSRF attempt) is refused 403 and sets no cookie
                    for (hdr, value) in [ "Origin", "https://attacker.example"; "Sec-Fetch-Site", "cross-site" ] do
                        use loginCsrfReq =
                            new HttpRequestMessage(HttpMethod.Post, "/auth/standin-signin?user=attacker")

                        loginCsrfReq.Headers.Add(hdr, value)
                        use! loginCsrfResp = host.Client.SendAsync loginCsrfReq
                        do! assertOpaqueRefusal HttpStatusCode.Forbidden [] loginCsrfResp

                        Expect.isTrue
                            (parseSetCookie opts.CookieName loginCsrfResp).IsNone
                            "refused login CSRF sets no cookie"
                })
                |> Async.AwaitTask
        }

        testCaseAsync
            "ConnectionRegister is thread-safe, isolates throwing closers, and permits re-entrant disposal without deadlock"
        <| async {
            let reg = ConnectionRegister.create ()
            let s1 = SessionId "session-alpha"
            let s2 = SessionId "session-beta"
            let order = ResizeArray<string>()

            let mutable h1Ref: IDisposable option = Option.None

            let h1 =
                reg
                |> ConnectionRegister.register s1 (fun () ->
                    order.Add "c1-before-dispose"
                    // Re-entrant Dispose and CloseSession inside closer must never deadlock
                    h1Ref |> Option.iter (fun d -> d.Dispose())
                    reg.CloseSession s1 |> ignore
                    order.Add "c1-after-dispose"
                    failwith "simulated transport close exception")

            h1Ref <- Some h1

            let _h2 = reg |> ConnectionRegister.register s1 (fun () -> order.Add "c2")

            let hSelf =
                reg |> ConnectionRegister.register s1 (fun () -> order.Add "c-self-closed")

            let mutable s2Closed = 0

            let hS2 =
                reg
                |> ConnectionRegister.register s2 (fun () -> Interlocked.Increment(&s2Closed) |> ignore)

            // Self-closing connection removes itself idempotently
            hSelf.Dispose()
            hSelf.Dispose()
            Expect.equal (ConnectionRegister.countForSession s1 reg) 2 "s1 holds 2 remaining connections"
            Expect.equal (ConnectionRegister.count reg) 3 "total count across s1 and s2 is 3"

            let closedCount = ConnectionRegister.closeSession s1 reg
            Expect.equal closedCount 2 "both remaining s1 connections closed"

            Expect.equal
                (List.ofSeq order)
                [ "c1-before-dispose"; "c1-after-dispose"; "c2" ]
                "registration order and exception isolation"

            Expect.isFalse (ConnectionRegister.hasConnections s1 reg) "s1 removed after closeSession"
            Expect.equal (Volatile.Read(&s2Closed)) 0 "s2 untouched when s1 closes"
            Expect.equal (ConnectionRegister.activeSessions reg) [ s2 ] "only s2 remains active"

            hS2.Dispose()
            Expect.equal (ConnectionRegister.count reg) 0 "register empty after last disposal"

            // Multi-threaded concurrent registration, self-disposal, and session close stress test
            let workers = 16
            let perWorker = 50
            let mutable invoked = 0

            let tasks = [|
                for w in 0 .. workers - 1 ->
                    Task.Run(fun () ->
                        let sid = SessionId(sprintf "concurrent-%d" (w % 4))

                        for i in 0 .. perWorker - 1 do
                            let handle = reg.Register(sid, fun () -> Interlocked.Increment(&invoked) |> ignore)

                            if i % 3 = 0 then
                                handle.Dispose()
                            elif i % 7 = 0 then
                                reg.CloseSession sid |> ignore)
            |]

            do! Task.WhenAll(tasks) |> Async.AwaitTask

            for sid in reg.ActiveSessions() do
                reg.CloseSession sid |> ignore

            Expect.equal reg.Count 0 "concurrent stress leaves zero leaked entries"
            Expect.isTrue (Volatile.Read(&invoked) > 0) "concurrent closers executed cleanly"
        }

        testCaseAsync
            "sign-out, revocation, and sign-in close connections BEFORE clearing or rotating cookies and BEFORE writing response, leaving other sessions of the same user untouched"
        <| async {
            do!
                (task {
                    let store = createInstrumentedStore ()
                    let connections = ConnectionRegister.create ()
                    let events = ConcurrentQueue<string>()
                    let replacements = ConcurrentQueue<SessionReplacement>()

                    let opts = {
                        configuredOptions store.Store (fun () -> 3000L) with
                            Connections = Some connections
                            OnSessionReplaced = Some(fun repl -> replacements.Enqueue repl)
                    }

                    let builder = WebApplication.CreateBuilder()
                    builder.WebHost.UseTestServer() |> ignore
                    builder.Services.AddFuaranIdentitySessions(opts) |> ignore
                    let app = builder.Build()
                    app.UseFuaranIdentitySessions() |> ignore

                    let mutable liveCtxForCloser: HttpContext option = Option.None

                    app.MapGet(
                        "/",
                        Func<HttpContext, Task>(fun ctx -> ctx.Response.WriteAsync(SessionAdapter.resolvePrincipal ctx))
                    )
                    |> ignore

                    app.MapGet(
                        "/live/connect",
                        Func<HttpContext, Task>(fun ctx ->
                            let composite = SessionAdapter.resolveConnectionPrincipal ctx
                            ctx.Response.WriteAsync composite)
                    )
                    |> ignore

                    app.MapPost(
                        "/auth/standin-signin",
                        Func<HttpContext, Task>(fun ctx ->
                            task {
                                liveCtxForCloser <- Some ctx

                                let subject = {
                                    Issuer = "https://idp.example"
                                    Id = "alice"
                                }

                                let! newId = SessionAdapter.signIn subject (SessionMethod.Custom "stand-in") ctx

                                let setCookieNow = string ctx.Response.Headers.SetCookie

                                Expect.isTrue
                                    (setCookieNow.Contains(SessionId.value newId, StringComparison.Ordinal))
                                    "cookie rotated after closer ran"

                                Expect.isFalse ctx.Response.HasStarted "response not started before endpoint writes"
                                events.Enqueue "2:signin-cookie-rotated"
                                let csrf = SessionAdapter.antiForgeryToken ctx |> Option.defaultValue ""
                                events.Enqueue "3:signin-response-writing"
                                do! ctx.Response.WriteAsync(sprintf "%s|%s" (SessionId.value newId) csrf)
                            }
                            :> Task)
                    )
                    |> ignore

                    app.MapPost(
                        "/auth/custom-signout",
                        Func<HttpContext, Task>(fun ctx ->
                            task {
                                liveCtxForCloser <- Some ctx
                                do! SessionAdapter.signOut ctx
                                let setCookieNow = string ctx.Response.Headers.SetCookie

                                Expect.isTrue
                                    (setCookieNow.Contains(opts.CookieName + "=", StringComparison.Ordinal))
                                    "cookie deleted after closer ran"

                                Expect.isFalse ctx.Response.HasStarted "response not started before status/write"
                                events.Enqueue "2:signout-cookie-cleared"
                                events.Enqueue "3:signout-response-writing"
                                ctx.Response.StatusCode <- StatusCodes.Status204NoContent
                            }
                            :> Task)
                    )
                    |> ignore

                    app.MapPost(
                        "/auth/revoke-self",
                        Func<HttpContext, Task>(fun ctx ->
                            task {
                                liveCtxForCloser <- Some ctx
                                let raw = ctx.Request.Cookies[opts.CookieName]
                                let! revoked = SessionAdapter.revokeSessionAsync (SessionId raw) ctx
                                Expect.isTrue revoked "revokeSessionAsync reports session affected"
                                let setCookieNow = string ctx.Response.Headers.SetCookie

                                Expect.isTrue
                                    (setCookieNow.Contains(opts.CookieName + "=", StringComparison.Ordinal))
                                    "cookie deleted after closer ran"

                                Expect.isFalse ctx.Response.HasStarted "response not started before status/write"
                                events.Enqueue "2:revoke-cookie-cleared"
                                events.Enqueue "3:revoke-response-writing"
                                ctx.Response.StatusCode <- StatusCodes.Status204NoContent
                            }
                            :> Task)
                    )
                    |> ignore

                    do! app.StartAsync()
                    use client = app.GetTestClient()
                    client.BaseAddress <- Uri "https://localhost"

                    try
                        // 1. Open anonymous session & register a closer verifying cookie is NOT yet rotated when closer fires
                        use! anonResp = client.GetAsync "/"
                        let anonSid = SessionId (parseSetCookie opts.CookieName anonResp).Value.Value

                        let _anonReg =
                            connections.Register(
                                anonSid,
                                fun () ->
                                    let ctx = liveCtxForCloser.Value
                                    let setCookieDuringClose = string ctx.Response.Headers.SetCookie

                                    Expect.equal
                                        setCookieDuringClose
                                        ""
                                        "Set-Cookie MUST NOT be written before closer runs at sign-in"

                                    Expect.isFalse
                                        ctx.Response.HasStarted
                                        "response MUST NOT have started before closer runs at sign-in"

                                    events.Enqueue "1:anon-connection-closed"
                            )

                        use signIn1 =
                            new HttpRequestMessage(HttpMethod.Post, "/auth/standin-signin")
                            |> withCookie opts.CookieName (SessionId.value anonSid)

                        signIn1.Headers.Add("Origin", "https://localhost")
                        use! signIn1Resp = client.SendAsync signIn1
                        let! signIn1Body = signIn1Resp.Content.ReadAsStringAsync()
                        let parts1 = signIn1Body.Split '|'
                        let device1Sid = SessionId parts1.[0]
                        let device1Csrf = parts1.[1]

                        Expect.equal
                            (events |> Seq.toList)
                            [
                                "1:anon-connection-closed"
                                "2:signin-cookie-rotated"
                                "3:signin-response-writing"
                            ]
                            "exact order at sign-in replacement: close connections -> rotate cookie -> write response"

                        Expect.equal
                            (replacements |> Seq.toList)
                            [
                                {
                                    EndedSessionId = anonSid
                                    StartedSessionId = device1Sid
                                }
                            ]
                            "OnSessionReplaced reports ended anonymous session and started signed-in session"

                        // 2. Second device signs in as the SAME user (alice), with no prior cookie (no replacement notice!)
                        let mutable dummy = Unchecked.defaultof<string>

                        while events.TryDequeue(&dummy) do
                            ()

                        use signIn2 = new HttpRequestMessage(HttpMethod.Post, "/auth/standin-signin")
                        signIn2.Headers.Add("Origin", "https://localhost")
                        use! signIn2Resp = client.SendAsync signIn2
                        let! signIn2Body = signIn2Resp.Content.ReadAsStringAsync()
                        let parts2 = signIn2Body.Split '|'
                        let device2Sid = SessionId parts2.[0]
                        let device2Csrf = parts2.[1]

                        Expect.equal
                            replacements.Count
                            1
                            "signing in with no prior session does not emit OnSessionReplaced"

                        // Attacker check: signing in with a forged unknown cookie or revoked cookie must NOT emit OnSessionReplaced
                        use forgedSignIn =
                            new HttpRequestMessage(HttpMethod.Post, "/auth/standin-signin")
                            |> withCookie opts.CookieName "forged-session-id-not-in-store"

                        forgedSignIn.Headers.Add("Origin", "https://localhost")
                        use! _forgedResp = client.SendAsync forgedSignIn

                        Expect.equal
                            replacements.Count
                            1
                            "forged unknown session cookie must NEVER trigger OnSessionReplaced"

                        // Register connections on both device 1 and device 2 for alice
                        while events.TryDequeue(&dummy) do
                            ()

                        let mutable device2Closed = 0

                        let _d1Reg =
                            connections.Register(
                                device1Sid,
                                fun () ->
                                    let ctx = liveCtxForCloser.Value
                                    let setCookieDuringClose = string ctx.Response.Headers.SetCookie

                                    Expect.equal
                                        setCookieDuringClose
                                        ""
                                        "Set-Cookie MUST NOT be deleted before closer runs at sign-out"

                                    Expect.isFalse
                                        ctx.Response.HasStarted
                                        "response MUST NOT have started before closer runs at sign-out"

                                    events.Enqueue "1:device1-connection-closed"
                            )

                        let _d2Reg =
                            connections.Register(device2Sid, fun () -> Interlocked.Increment(&device2Closed) |> ignore)

                        // Sign out on device 1
                        use signOut1 =
                            new HttpRequestMessage(HttpMethod.Post, "/auth/custom-signout")
                            |> withCookie opts.CookieName (SessionId.value device1Sid)

                        signOut1.Headers.Add("Origin", "https://localhost")

                        signOut1.Content <-
                            new FormUrlEncodedContent([ KeyValuePair(opts.AntiForgeryFieldName, device1Csrf) ])

                        use! signOut1Resp = client.SendAsync signOut1
                        Expect.equal signOut1Resp.StatusCode HttpStatusCode.NoContent "device 1 sign-out succeeds"

                        Expect.equal
                            (events |> Seq.toList)
                            [
                                "1:device1-connection-closed"
                                "2:signout-cookie-cleared"
                                "3:signout-response-writing"
                            ]
                            "exact order at sign-out: close connections -> clear cookie -> write response"

                        Expect.equal
                            (Volatile.Read(&device2Closed))
                            0
                            "device 2 connection of same user untouched by device 1 sign-out"

                        Expect.isTrue (connections.HasConnections device2Sid) "device 2 remains registered"

                        // Explicit revocation on device 2 enforces the exact same order
                        while events.TryDequeue(&dummy) do
                            ()

                        connections.CloseSession device2Sid |> ignore
                        device2Closed <- 0

                        let _d2RegOrder =
                            connections.Register(
                                device2Sid,
                                fun () ->
                                    let ctx = liveCtxForCloser.Value

                                    Expect.equal
                                        (string ctx.Response.Headers.SetCookie)
                                        ""
                                        "Set-Cookie empty during revoke closer"

                                    Expect.isFalse ctx.Response.HasStarted "response unstarted during revoke closer"
                                    events.Enqueue "1:device2-revoked-closed"
                            )

                        use revoke2 =
                            new HttpRequestMessage(HttpMethod.Post, "/auth/revoke-self")
                            |> withCookie opts.CookieName (SessionId.value device2Sid)

                        revoke2.Headers.Add("Origin", "https://localhost")

                        revoke2.Content <-
                            new FormUrlEncodedContent([ KeyValuePair(opts.AntiForgeryFieldName, device2Csrf) ])

                        use! revoke2Resp = client.SendAsync revoke2
                        Expect.equal revoke2Resp.StatusCode HttpStatusCode.NoContent "device 2 explicit revoke succeeds"

                        Expect.equal
                            (events |> Seq.toList)
                            [
                                "1:device2-revoked-closed"
                                "2:revoke-cookie-cleared"
                                "3:revoke-response-writing"
                            ]
                            "exact order at explicit revocation: close connections -> clear cookie -> write response"
                    finally
                        app.StopAsync().GetAwaiter().GetResult()
                        (app :> IDisposable).Dispose()
                })
                |> Async.AwaitTask
        }

        testCaseAsync
            "sweep records active use without moving ExpiresAt, closes connections at absolute limit, and canPush blocks pre-sweep pushes"
        <| async {
            do!
                (task {
                    let store = MemoryStore.createSessions ()
                    let connections = ConnectionRegister.create ()
                    let mutable now = 1000L

                    let opts = {
                        configuredOptions store (fun () -> Volatile.Read(&now)) with
                            IdleLimit = 600L
                            AbsoluteLimit = 3600L
                            Connections = Some connections
                    }

                    use! host = startTestHost opts

                    // Issue session at t = 1000 (IdleLimit = 600 -> initial idle at 1600; ExpiresAt = 4600)
                    use! anonResp = host.Client.GetAsync "/"
                    let sid = SessionId (parseSetCookie opts.CookieName anonResp).Value.Value
                    let mutable closed = 0

                    use _reg =
                        connections.Register(sid, fun () -> Interlocked.Increment(&closed) |> ignore)

                    // Sweep across IdleLimit at t = 1500 and t = 2200 while open connection is registered
                    Volatile.Write(&now, 1500L)
                    SessionAdapter.sweep 1500L host.App.Services
                    Volatile.Write(&now, 2200L)
                    SessionAdapter.sweep 2200L host.App.Services

                    Expect.equal (Volatile.Read(&closed)) 0 "watcher connection stays open across IdleLimit"
                    let! afterSweep = store.Find sid |> Async.StartAsTask
                    Expect.equal afterSweep.Value.LastUsedAt 2200L "sweep updated LastUsedAt to 2200"
                    Expect.equal afterSweep.Value.ExpiresAt 4600L "sweep NEVER extends ExpiresAt"
                    Expect.isTrue (SessionAdapter.canPush 2500L sid host.App.Services) "canPush true while active"

                    // At t = 4599 (1 tick before ExpiresAt): still active
                    Expect.isTrue (SessionAdapter.canPush 4599L sid host.App.Services) "canPush true at ExpiresAt - 1"
                    Expect.equal (Volatile.Read(&closed)) 0 "connection still open at ExpiresAt - 1"

                    // At t = 4600 (exact ExpiresAt boundary), BEFORE next sweep runs: canPush returns false and closes immediately!
                    Expect.isFalse
                        (SessionAdapter.canPush 4600L sid host.App.Services)
                        "canPush false at exact ExpiresAt before sweep"

                    Expect.equal (Volatile.Read(&closed)) 1 "canPush immediately closed expired session connection"
                    Expect.isFalse (connections.HasConnections sid) "expired session removed from ConnectionRegister"

                    // Verify sweep itself also closes at exact ExpiresAt when no prior canPush ran
                    Volatile.Write(&now, 5000L)
                    use! anonResp2 = host.Client.GetAsync "/"
                    let sid2 = SessionId (parseSetCookie opts.CookieName anonResp2).Value.Value
                    let mutable closed2 = 0

                    use _reg2 =
                        connections.Register(sid2, fun () -> Interlocked.Increment(&closed2) |> ignore)

                    SessionAdapter.sweep 8599L host.App.Services
                    Expect.equal (Volatile.Read(&closed2)) 0 "open at ExpiresAt - 1 (8599)"
                    SessionAdapter.sweep 8600L host.App.Services
                    Expect.equal (Volatile.Read(&closed2)) 1 "sweep closed connection at exact ExpiresAt (8600)"
                })
                |> Async.AwaitTask
        }

        testCase
            "composite connection principal string round-trips byte-for-byte and stays disjoint from bare principal forms"
        <| fun () ->
            let sid = SessionId "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_~."

            let subjects = [
                {
                    Issuer = "https://idp.example"
                    Id = "alice"
                }
                {
                    Issuer = "https://idp.example:8443/path|pipe"
                    Id = "user:1|s:2:ab|anon:z"
                }
                {
                    Issuer = "https:// emoji-\U0001F680.example"
                    Id = "sub-\U0001F3BC"
                }
            ]

            for subj in subjects do
                let corePrincipal = Subject.format subj
                let composite = SessionAdapter.formatConnectionPrincipal sid corePrincipal
                Expect.isTrue (composite.StartsWith("s:", StringComparison.Ordinal)) "composite starts with s:"
                Expect.isNone (PrincipalForm.tryParse composite) "composite never parses as a bare PrincipalForm"

                match SessionAdapter.trySplitConnectionPrincipal composite with
                | Option.None -> failtestf "expected composite '%s' to split" composite
                | Some(parsedSid, parsedPrincipal) ->
                    Expect.equal parsedSid sid "SessionId round-trips"

                    Expect.equal
                        parsedPrincipal
                        corePrincipal
                        "principal half is byte-for-byte identical to Subject.format"

                // Bare Subject string (even one containing pipes and digits!) must never parse as a composite string
                Expect.isNone
                    (SessionAdapter.trySplitConnectionPrincipal corePrincipal)
                    "bare Subject string rejected by trySplitConnectionPrincipal"

            let trickyBare = Subject.format { Issuer = "stub"; Id = "|4:stubbob" }
            Expect.isNone (SessionAdapter.trySplitConnectionPrincipal trickyBare) "4:stub|4:stubbob rejected"

            let anonPrincipal = SessionId.formatAnonymous sid
            let anonComposite = SessionAdapter.formatConnectionPrincipal sid anonPrincipal

            Expect.equal
                (SessionAdapter.trySplitConnectionPrincipal anonComposite)
                (Some(sid, anonPrincipal))
                "anonymous composite round-trips"

            Expect.isNone (SessionAdapter.trySplitConnectionPrincipal anonPrincipal) "bare anonymous string rejected"
            Expect.isNone (SessionAdapter.trySplitConnectionPrincipal "") "empty refused string rejected"

            Expect.isNone
                (SessionAdapter.trySplitConnectionPrincipal "s:04:abcd|4:stubuser")
                "leading zero length rejected"

            Expect.isNone
                (SessionAdapter.trySplitConnectionPrincipal "s:4:bad!|4:stubuser")
                "invalid SessionId token rejected"

            Expect.isNone (SessionAdapter.trySplitConnectionPrincipal "s:4:abcd:4:stubuser") "wrong delimiter rejected"

            Expect.isNone
                (SessionAdapter.trySplitConnectionPrincipal "s:4:abcd|not-a-valid-principal")
                "invalid principal half rejected"
    ]
