// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

namespace Fuaran.Identity.AspNetCore

open System
open System.IO
open System.Runtime.CompilerServices
open System.Security.Cryptography
open System.Text
open System.Threading
open System.Threading.Tasks
open Microsoft.AspNetCore.Builder
open Microsoft.AspNetCore.Hosting
open Microsoft.AspNetCore.Http
open Microsoft.Extensions.DependencyInjection
open Microsoft.Extensions.Logging
open Fuaran.Identity

/// Cached per-request session evaluation stored in `HttpContext.Items`.
type internal RequestSessionState = {
    Decision: Decision
    SessionId: SessionId option
    Record: SessionRecord option
    CsrfToken: string option
}

/// Validated runtime state registered as a singleton in the ASP.NET Core service container.
type internal SessionRuntime
    (
        options: AdapterOptions,
        classification: ConfigClassification,
        csrfSecret: byte[],
        connections: ConnectionRegister,
        normalizedPaths: (string * PathRule) list,
        normalizedFormPaths: string list,
        normalizedSignInCallbacks: string list,
        normalizedAllowedOrigins: Set<string>
    ) =
    let mutable startupLogged = 0
    let storeGate = new SemaphoreSlim(1, 1)

    member _.Options = options
    member _.Classification = classification
    member _.CsrfSecret = csrfSecret
    member _.Connections = connections
    member _.StoreGate = storeGate
    member _.NormalizedPaths = normalizedPaths
    member _.NormalizedFormPaths = normalizedFormPaths
    member _.NormalizedSignInCallbacks = normalizedSignInCallbacks
    member _.NormalizedAllowedOrigins = normalizedAllowedOrigins

    member _.TryMarkStartupLogged() : bool =
        Interlocked.CompareExchange(&startupLogged, 1, 0) = 0

/// ASP.NET Core cookie session adapter over `Fuaran.Identity`: classified startup validation, single-lookup
/// per-request session decisions, anonymous session issuance, sign-in and sign-out transitions, deterministic
/// live-connection termination and active-use sweeps, cross-site and constant-time form anti-forgery checks,
/// opaque 401 and 403 refusals, and host principal projections.
module SessionAdapter =

    let private requestStateKey = obj ()
    let private csrfVerifiedKey = obj ()

    [<Literal>]
    let private LoggerCategory = "Fuaran.Identity.AspNetCore"

    let private toBase64Url (bytes: byte[]) : string =
        Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_')

    /// Build the normative session `CookieOptions`: `HttpOnly = true`, `Secure = true`, `SameSite = Lax`, `Path = "/"`.
    let cookieOptions () : CookieOptions =
        CookieOptions(HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax, Path = "/")

    /// Mint a fresh 256-bit cryptographic `SessionId` encoded as 43 unreserved Base64url ASCII characters.
    let mintSessionId () : SessionId =
        let raw = RandomNumberGenerator.GetBytes 32 |> toBase64Url

        match SessionId.tryCreate raw with
        | Some id -> id
        | Option.None -> invalidOp "minted Base64url session token failed SessionId validation"

    /// Compute the per-session form anti-forgery token from `csrfSecret` and `sessionId`.
    let internal computeCsrfToken (csrfSecret: byte[]) (SessionId rawId) : string =
        let payload = Encoding.UTF8.GetBytes("fuaran-csrf-v1:" + rawId)
        HMACSHA256.HashData(csrfSecret, payload) |> toBase64Url

    /// Constant-time UTF-8 byte comparison for per-session form anti-forgery tokens.
    let verifyCsrfTokenConstantTime (expectedToken: string) (submittedToken: string) : bool =
        if isNull expectedToken || isNull submittedToken then
            false
        else
            let expectedBytes = Encoding.UTF8.GetBytes expectedToken
            let submittedBytes = Encoding.UTF8.GetBytes submittedToken

            CryptographicOperations.FixedTimeEquals(
                ReadOnlySpan<byte>(expectedBytes),
                ReadOnlySpan<byte>(submittedBytes)
            )

    /// Total configuration classifier (`Configured`, `SessionsOnly`, or `Invalid` with all defects).
    let classifyConfig (options: AdapterOptions) : ConfigClassification = AdapterConfig.classify options

    let internal buildRuntime (options: AdapterOptions) : SessionRuntime =
        let classification = AdapterConfig.classify options

        let csrfSecret =
            match options.CsrfSecret with
            | Some secret when not (isNull secret) && secret.Length >= 32 -> Array.copy secret
            | _ -> RandomNumberGenerator.GetBytes 32

        let normalizedPaths =
            options.Paths
            |> List.choose (fun r ->
                match AdapterConfig.normalizePathPrefix r.Prefix with
                | Ok norm -> Some(norm, r)
                | Error _ -> Option.None)

        let normalizedFormPaths =
            options.FormProtectedPaths
            |> List.choose (fun p ->
                match AdapterConfig.normalizePathPrefix p with
                | Ok norm -> Some norm
                | Error _ -> Option.None)

        let normalizedSignInCallbacks =
            match options.SignIn with
            | Some signIn ->
                match AdapterConfig.normalizePathPrefix signIn.CallbackPath with
                | Ok norm -> [ norm ]
                | Error _ -> []
            | Option.None -> []

        let normalizedAllowedOrigins =
            options.AllowedOrigins
            |> List.choose (fun o ->
                match AdapterConfig.normalizeOrigin o with
                | Ok norm -> Some norm
                | Error _ -> Option.None)
            |> Set.ofList

        let connections =
            match options.Connections with
            | Some reg when not (obj.ReferenceEquals(reg, null)) -> reg
            | _ -> ConnectionRegister.create ()

        SessionRuntime(
            options,
            classification,
            csrfSecret,
            connections,
            normalizedPaths,
            normalizedFormPaths,
            normalizedSignInCallbacks,
            normalizedAllowedOrigins
        )

    let private tryResolveLogger (services: IServiceProvider) : ILogger option =
        if isNull services then
            Option.None
        else
            match services.GetService(typeof<ILoggerFactory>) with
            | :? ILoggerFactory as lf -> Some(lf.CreateLogger LoggerCategory)
            | _ -> Option.None

    let internal ensureValidatedAndLogged (runtime: SessionRuntime) (services: IServiceProvider) : unit =
        if runtime.TryMarkStartupLogged() then
            let message = AdapterConfig.formatStartupLog runtime.Options runtime.Classification

            match tryResolveLogger services with
            | Option.None -> ()
            | Some logger ->
                match runtime.Classification with
                | ConfigClassification.Configured -> logger.LogInformation("{StartupClassification}", message)
                | ConfigClassification.SessionsOnly -> logger.LogWarning("{StartupClassification}", message)
                | ConfigClassification.Invalid _ -> logger.LogCritical("{StartupClassification}", message)

        match runtime.Classification with
        | ConfigClassification.Configured
        | ConfigClassification.SessionsOnly -> ()
        | ConfigClassification.Invalid defects ->
            raise (InvalidOperationException(AdapterConfig.formatDefectsMessage defects))

    let private requireRuntimeFromServices (services: IServiceProvider) : SessionRuntime =
        if isNull services then
            nullArg (nameof services)

        match services.GetService(typeof<SessionRuntime>) with
        | :? SessionRuntime as runtime -> runtime
        | _ ->
            invalidOp
                "Fuaran.Identity.AspNetCore is not registered on this host; call AddFuaranIdentitySessions on IServiceCollection."

    let private requireRuntime (ctx: HttpContext) : SessionRuntime =
        if isNull ctx then
            nullArg (nameof ctx)

        if isNull ctx.RequestServices then
            invalidOp
                "HttpContext.RequestServices is null; register Fuaran.Identity.AspNetCore via AddFuaranIdentitySessions."

        requireRuntimeFromServices ctx.RequestServices

    let private withStoreGateAsync (gateOpt: SemaphoreSlim option) (work: unit -> Task<'T>) : Task<'T> =
        match gateOpt with
        | Option.None -> work ()
        | Some gate -> task {
            do! gate.WaitAsync()

            try
                return! work ()
            finally
                gate.Release() |> ignore
          }

    let private computeExpiresAt (now: int64) (absoluteLimit: int64) : int64 =
        if absoluteLimit <= 0L then
            now
        elif now <= Int64.MaxValue - absoluteLimit then
            now + absoluteLimit
        else
            Int64.MaxValue

    let private readRawCookieValue (cookieName: string) (ctx: HttpContext) : string option =
        match ctx.Request.Cookies.TryGetValue cookieName with
        | true, value -> Some(if isNull value then "" else value)
        | false, _ ->
            let rawHeader = ctx.Request.Headers.Cookie

            if
                rawHeader.Count > 0
                && ctx.Request.Cookies.Count = 0
                && (rawHeader |> Seq.exists (fun s -> not (String.IsNullOrWhiteSpace s)))
            then
                Some ""
            else
                Option.None

    let private describeRefusal (reason: Refusal) : string =
        match reason with
        | Refusal.NonePresented -> "no session credential presented"
        | Refusal.Malformed -> "malformed session credential"
        | Refusal.Unknown -> "unknown session identifier"
        | Refusal.Revoked -> "revoked session"
        | Refusal.Expired -> "expired session"
        | Refusal.Idle -> "idle session"

    let private writeOpaqueRefusal (ctx: HttpContext) (statusCode: int) (reasonForLog: string) : unit =
        match tryResolveLogger ctx.RequestServices with
        | Some logger ->
            logger.LogWarning(
                "Refused request ({StatusCode}) on {Method} {Path}: {Reason}",
                statusCode,
                ctx.Request.Method,
                ctx.Request.Path.Value,
                reasonForLog
            )
        | Option.None -> ()

        ctx.Response.StatusCode <- statusCode
        ctx.Response.ContentLength <- Nullable<int64>(0L)

    let internal isSafeReadMethod (method: string) : bool =
        HttpMethods.IsGet method
        || HttpMethods.IsHead method
        || HttpMethods.IsOptions method
        || HttpMethods.IsTrace method

    let internal isSafeNavigationMethod (method: string) : bool =
        HttpMethods.IsGet method || HttpMethods.IsHead method

    let internal checkCrossSiteHeaders (runtime: SessionRuntime) (ctx: HttpContext) : Result<unit, string> =
        let secFetch = ctx.Request.Headers["Sec-Fetch-Site"]

        let isCrossSiteFetch =
            secFetch.Count > 0
            && (secFetch
                |> Seq.exists (fun v ->
                    not (isNull v)
                    && String.Equals(v.Trim(), "cross-site", StringComparison.OrdinalIgnoreCase)))

        if isCrossSiteFetch then
            Error "cross-site Sec-Fetch-Site header"
        else
            let originValues = ctx.Request.Headers.Origin

            if originValues.Count = 0 then
                Ok()
            elif originValues.Count > 1 then
                Error "multiple Origin header values"
            else
                match AdapterConfig.normalizeOrigin originValues.[0] with
                | Error why -> Error(sprintf "invalid Origin header (%s)" why)
                | Ok requestOrigin ->
                    let ownRaw =
                        if ctx.Request.Host.HasValue then
                            sprintf "%s://%s" ctx.Request.Scheme ctx.Request.Host.Value
                        else
                            ""

                    let matchesOwn =
                        match AdapterConfig.normalizeOrigin ownRaw with
                        | Ok ownOrigin -> String.Equals(requestOrigin, ownOrigin, StringComparison.Ordinal)
                        | Error _ -> false

                    if matchesOwn || runtime.NormalizedAllowedOrigins.Contains requestOrigin then
                        Ok()
                    else
                        Error "Origin header does not match request host or allowed origins"

    let internal evaluateOnceAsync (runtime: SessionRuntime) (ctx: HttpContext) : Task<RequestSessionState> =
        match ctx.Items.TryGetValue requestStateKey with
        | true, (:? RequestSessionState as cached) -> Task.FromResult cached
        | _ -> task {
            let rawCookie = readRawCookieValue runtime.Options.CookieName ctx
            let credential = Credential.parseSession rawCookie
            let now = runtime.Options.Clock()

            let! state =
                match credential, runtime.Options.Store with
                | Credential.Session sessionId, Some store ->
                    withStoreGateAsync (Some runtime.StoreGate) (fun () -> task {
                        let! recordOpt = store.Find sessionId |> Async.StartAsTask
                        let decision = Session.decide now credential recordOpt

                        match decision, recordOpt with
                        | Decision.Admitted _, Some record
                        | Decision.Anonymous _, Some record ->
                            let updated =
                                if now > record.LastUsedAt then
                                    SessionRecord.recordUse now record
                                else
                                    record

                            do! store.Put updated.Id updated |> Async.StartAsTask
                            let csrf = computeCsrfToken runtime.CsrfSecret sessionId

                            return {
                                Decision = decision
                                SessionId = Some sessionId
                                Record = Some updated
                                CsrfToken = Some csrf
                            }
                        | _ ->
                            return {
                                Decision = decision
                                SessionId = Option.None
                                Record = Option.None
                                CsrfToken = Option.None
                            }
                    })
                | _ ->
                    let decision = Session.decide now credential Option.None

                    Task.FromResult {
                        Decision = decision
                        SessionId = Option.None
                        Record = Option.None
                        CsrfToken = Option.None
                    }

            ctx.Items[requestStateKey] <- box state
            return state
          }

    let private issueAnonymousAsync
        (runtime: SessionRuntime)
        (store: SessionStore)
        (ctx: HttpContext)
        : Task<RequestSessionState> =
        task {
            let now = runtime.Options.Clock()
            let sessionId = mintSessionId ()
            let expiresAt = computeExpiresAt now runtime.Options.AbsoluteLimit

            let record =
                SessionRecord.issueAnonymous sessionId expiresAt runtime.Options.IdleLimit now

            do!
                withStoreGateAsync (Some runtime.StoreGate) (fun () -> task {
                    do! store.Put record.Id record |> Async.StartAsTask
                })

            ctx.Response.Cookies.Append(runtime.Options.CookieName, SessionId.value sessionId, cookieOptions ())

            let csrf = computeCsrfToken runtime.CsrfSecret sessionId

            let state = {
                Decision = Decision.Anonymous sessionId
                SessionId = Some sessionId
                Record = Some record
                CsrfToken = Some csrf
            }

            ctx.Items[requestStateKey] <- box state
            return state
        }

    let internal verifyFormTokenAsync
        (runtime: SessionRuntime)
        (state: RequestSessionState)
        (requireFormBody: bool)
        (ctx: HttpContext)
        : Task<Result<unit, int * string>> =
        match ctx.Items.TryGetValue csrfVerifiedKey with
        | true, (:? bool as true) -> Task.FromResult(Ok())
        | _ ->
            if not ctx.Request.HasFormContentType then
                if requireFormBody then
                    Task.FromResult(
                        Error(StatusCodes.Status403Forbidden, "missing form content-type for form-protected request")
                    )
                else
                    Task.FromResult(Ok())
            else
                match state.CsrfToken with
                | Option.None ->
                    Task.FromResult(Error(StatusCodes.Status401Unauthorized, "form submission has no active session"))
                | Some expectedToken -> task {
                    try
                        let! form = ctx.Request.ReadFormAsync(ctx.RequestAborted)
                        let values = form.[runtime.Options.AntiForgeryFieldName]

                        if values.Count <> 1 then
                            return Error(StatusCodes.Status403Forbidden, "missing or duplicate form anti-forgery token")
                        elif verifyCsrfTokenConstantTime expectedToken values.[0] then
                            ctx.Items[csrfVerifiedKey] <- box true
                            return Ok()
                        else
                            return Error(StatusCodes.Status403Forbidden, "invalid form anti-forgery token")
                    with
                    | :? InvalidDataException
                    | :? InvalidOperationException ->
                        return Error(StatusCodes.Status403Forbidden, "malformed form body")
                  }

    /// Evaluate the request's session decision asynchronously at most once per `HttpContext`, caching the result on `HttpContext.Items`.
    let decideAsync (ctx: HttpContext) : Task<Decision> =
        let runtime = requireRuntime ctx

        task {
            let! state = evaluateOnceAsync runtime ctx
            return state.Decision
        }

    /// Evaluate or read the request's cached session decision at most once per `HttpContext`.
    let decide (ctx: HttpContext) : Decision =
        let runtime = requireRuntime ctx
        (evaluateOnceAsync runtime ctx).GetAwaiter().GetResult().Decision

    /// Project the request's session decision to its canonical principal string (`<len>:<issuer><id>` or `anon:<id>`), or `""` when refused.
    /// Suitable directly as a server-driven UI tier's `HttpContext -> string` principal resolver.
    let resolvePrincipal (ctx: HttpContext) : string =
        decide ctx |> Decision.principalStringOrEmpty

    /// Project the request's session decision to `Some` canonical principal string when admitted or anonymous, or `None` when refused.
    let tryPrincipalString (ctx: HttpContext) : string option =
        decide ctx |> Decision.tryPrincipalString

    /// Project the request's session decision to `Some PrincipalForm` when admitted or anonymous, or `None` when refused.
    let tryPrincipalForm (ctx: HttpContext) : PrincipalForm option = decide ctx |> Decision.tryPrincipalForm

    /// Return `Some Subject` when the request is admitted as a signed-in subject, or `None` when anonymous or refused.
    let trySubject (ctx: HttpContext) : Subject option =
        match decide ctx with
        | Decision.Admitted subject -> Some subject
        | Decision.Anonymous _
        | Decision.Refused _ -> Option.None

    /// Return the per-session form anti-forgery token for the request's active session, or `None` when refused.
    let antiForgeryToken (ctx: HttpContext) : string option =
        let runtime = requireRuntime ctx
        (evaluateOnceAsync runtime ctx).GetAwaiter().GetResult().CsrfToken

    /// Return the host's `ConnectionRegister` from its `IServiceProvider`.
    let connectionRegisterFromServices (services: IServiceProvider) : ConnectionRegister =
        (requireRuntimeFromServices services).Connections

    /// Return the host's `ConnectionRegister` from `HttpContext`.
    let connectionRegister (ctx: HttpContext) : ConnectionRegister = (requireRuntime ctx).Connections

    /// Register an open connection under `sessionId` on the host's `ConnectionRegister`, returning an `IDisposable`
    /// that removes the entry when the connection closes on its own.
    let registerConnection (sessionId: SessionId) (close: unit -> unit) (services: IServiceProvider) : IDisposable =
        (connectionRegisterFromServices services).Register(sessionId, close)

    /// Format a `SessionId` and a canonical principal string (`Subject.format` or `SessionId.formatAnonymous`) into
    /// an injective composite connection-principal string (`s:<sid-len>:<session-id>|<principal-string>`).
    /// Begins with `"s:"`, so it is strictly disjoint from bare subject strings (`'1'..'9'`), bare anonymous session
    /// strings (`"anon:"`), and the empty refused string `""`.
    let formatConnectionPrincipal (sessionId: SessionId) (principalString: string) : string =
        if not (SessionId.isValidId sessionId) then
            invalidArg (nameof sessionId) "SessionId must hold a well-formed session identifier token."

        match PrincipalForm.tryParse principalString with
        | Some form when String.Equals(PrincipalForm.format form, principalString, StringComparison.Ordinal) ->
            let rawSid = SessionId.value sessionId
            "s:" + string rawSid.Length + ":" + rawSid + "|" + principalString
        | _ ->
            invalidArg
                (nameof principalString)
                "principalString must be a canonical Subject or anonymous SessionId principal string."

    /// Split a composite connection-principal string (`s:<sid-len>:<session-id>|<principal-string>`) back into
    /// `(sessionId, principalString)`, where `principalString` is byte-for-byte identical to the canonical core
    /// principal string form (`Subject.format` or `SessionId.formatAnonymous`), or `None` when empty or malformed.
    let trySplitConnectionPrincipal (connectionPrincipal: string) : (SessionId * string) option =
        if isNull connectionPrincipal then
            Option.None
        else
            let totalLen = connectionPrincipal.Length

            if
                totalLen < 10
                || connectionPrincipal.[0] <> 's'
                || connectionPrincipal.[1] <> ':'
                || connectionPrincipal.[2] < '1'
                || connectionPrincipal.[2] > '9'
            then
                Option.None
            else
                let mutable i = 2
                let mutable acc = 0
                let mutable overflow = false

                while i < totalLen
                      && connectionPrincipal.[i] >= '0'
                      && connectionPrincipal.[i] <= '9'
                      && not overflow do
                    let digit = int connectionPrincipal.[i] - int '0'
                    acc <- acc * 10 + digit

                    if acc > SessionId.MaxLength then
                        overflow <- true

                    i <- i + 1

                if overflow || acc < 1 || i >= totalLen || connectionPrincipal.[i] <> ':' then
                    Option.None
                else
                    let sidStart = i + 1
                    let sepIdx = sidStart + acc

                    if sepIdx >= totalLen - 1 || connectionPrincipal.[sepIdx] <> '|' then
                        Option.None
                    else
                        let rawSid = connectionPrincipal.Substring(sidStart, acc)
                        let principalPart = connectionPrincipal.Substring(sepIdx + 1)

                        match SessionId.tryCreate rawSid, PrincipalForm.tryParse principalPart with
                        | Some sid, Some form when
                            String.Equals(PrincipalForm.format form, principalPart, StringComparison.Ordinal)
                            ->
                            Some(sid, principalPart)
                        | _ -> Option.None

    /// Project the request's session decision to `Some` composite connection-principal string naming both the active
    /// `SessionId` and the canonical core principal string when admitted or anonymous, or `None` when refused.
    let tryConnectionPrincipal (ctx: HttpContext) : string option =
        let runtime = requireRuntime ctx
        let state = (evaluateOnceAsync runtime ctx).GetAwaiter().GetResult()

        match state.SessionId, Decision.tryPrincipalString state.Decision with
        | Some sessionId, Some principalString -> Some(formatConnectionPrincipal sessionId principalString)
        | _ -> Option.None

    /// Project the request's session decision to a composite connection-principal string naming both the active
    /// `SessionId` and the canonical core principal string, or `""` when refused. Suitable directly as a transport's
    /// `HttpContext -> string` principal resolver so the transport binds its connection token to the session while
    /// `trySplitConnectionPrincipal` hands the host back `(SessionId, principalString)`.
    let resolveConnectionPrincipal (ctx: HttpContext) : string =
        match tryConnectionPrincipal ctx with
        | Some composite -> composite
        | Option.None -> ""

    let private tryCookieSessionId (runtime: SessionRuntime) (ctx: HttpContext) : SessionId option =
        match Credential.parseSession (readRawCookieValue runtime.Options.CookieName ctx) with
        | Credential.Session id -> Some id
        | _ -> Option.None

    let private tryCachedSessionId (ctx: HttpContext) : SessionId option =
        match ctx.Items.TryGetValue requestStateKey with
        | true, (:? RequestSessionState as cached) -> cached.SessionId
        | _ -> Option.None

    let private clearSessionCookieAndCache (runtime: SessionRuntime) (ctx: HttpContext) : unit =
        ctx.Response.Cookies.Delete(runtime.Options.CookieName, cookieOptions ())

        ctx.Items[requestStateKey] <-
            box {
                Decision = Decision.Refused Refusal.Revoked
                SessionId = Option.None
                Record = Option.None
                CsrfToken = Option.None
            }

    /// Sign in `subject` under `method`: mints a new cryptographic session identifier, removes any prior session record
    /// so the old identifier is dead from this response onward, stores the new `SessionRecord`, closes every open
    /// connection of the ended session BEFORE rotating the session cookie and BEFORE writing the response, and notifies
    /// `AdapterOptions.OnSessionReplaced` when an active prior session was replaced.
    let signIn (subject: Subject) (method: SessionMethod) (ctx: HttpContext) : Task<SessionId> =
        let runtime = requireRuntime ctx

        if runtime.Classification <> ConfigClassification.Configured then
            raise (
                InvalidOperationException
                    "Sign-in is not available when Fuaran.Identity.AspNetCore is running in SessionsOnly mode."
            )

        if not (Subject.isValid subject) then
            invalidArg (nameof subject) "Subject must carry a non-empty Issuer and a non-empty Id."

        let store =
            match runtime.Options.Store with
            | Some s -> s
            | Option.None -> invalidOp "Session store is not configured."

        task {
            let rawCookieIdOpt = tryCookieSessionId runtime ctx

            let hadCachedState, cachedIdOpt, cachedRecordOpt =
                match ctx.Items.TryGetValue requestStateKey with
                | true, (:? RequestSessionState as cached) -> true, cached.SessionId, cached.Record
                | _ -> false, Option.None, Option.None

            let candidateOldIdOpt =
                match cachedIdOpt with
                | Some id -> Some id
                | Option.None -> rawCookieIdOpt

            let mutable newId = mintSessionId ()

            while Some newId = candidateOldIdOpt || Some newId = rawCookieIdOpt do
                newId <- mintSessionId ()

            let now = runtime.Options.Clock()
            let expiresAt = computeExpiresAt now runtime.Options.AbsoluteLimit

            let! activePriorRecordOpt, newRecord =
                withStoreGateAsync (Some runtime.StoreGate) (fun () -> task {
                    let! verifiedPriorOpt =
                        match cachedRecordOpt with
                        | Some activeRecord -> Task.FromResult(Some activeRecord)
                        | Option.None when hadCachedState -> Task.FromResult Option.None
                        | Option.None ->
                            match candidateOldIdOpt with
                            | Option.None -> Task.FromResult Option.None
                            | Some oldId -> task {
                                let! foundOpt = store.Find oldId |> Async.StartAsTask

                                match Session.decide now (Credential.Session oldId) foundOpt, foundOpt with
                                | (Decision.Admitted _ | Decision.Anonymous _), Some activeRecord ->
                                    return Some activeRecord
                                | _ -> return Option.None
                              }

                    let created =
                        match verifiedPriorOpt with
                        | Some previous ->
                            SessionRecord.replace
                                newId
                                (Some subject)
                                method
                                expiresAt
                                runtime.Options.IdleLimit
                                now
                                previous
                        | Option.None ->
                            SessionRecord.issue newId (Some subject) method expiresAt runtime.Options.IdleLimit now

                    match candidateOldIdOpt with
                    | Some oldId -> do! store.Remove oldId |> Async.StartAsTask
                    | Option.None -> ()

                    match rawCookieIdOpt with
                    | Some rawId when Some rawId <> candidateOldIdOpt -> do! store.Remove rawId |> Async.StartAsTask
                    | _ -> ()

                    do! store.Put created.Id created |> Async.StartAsTask
                    return verifiedPriorOpt, created
                })

            // Mandatory termination order: close ended session connections FIRST, rotate cookie SECOND, write response THIRD.
            match candidateOldIdOpt with
            | Some oldId -> runtime.Connections.CloseSession oldId |> ignore
            | Option.None -> ()

            match rawCookieIdOpt with
            | Some rawId when Some rawId <> candidateOldIdOpt -> runtime.Connections.CloseSession rawId |> ignore
            | _ -> ()

            ctx.Response.Cookies.Append(runtime.Options.CookieName, SessionId.value newId, cookieOptions ())

            let csrf = computeCsrfToken runtime.CsrfSecret newId

            let updatedState = {
                Decision = Decision.Admitted subject
                SessionId = Some newId
                Record = Some newRecord
                CsrfToken = Some csrf
            }

            ctx.Items[requestStateKey] <- box updatedState

            match activePriorRecordOpt, runtime.Options.OnSessionReplaced with
            | Some previous, Some onReplaced ->
                onReplaced {
                    EndedSessionId = previous.Id
                    StartedSessionId = newId
                }
            | _ -> ()

            return newId
        }

    let private revokeInStoreAndCloseAsync
        (gateOpt: SemaphoreSlim option)
        (now: int64)
        (storeOpt: SessionStore option)
        (connections: ConnectionRegister)
        (sessionId: SessionId)
        : Task<bool> =
        if not (SessionId.isValidId sessionId) then
            invalidArg (nameof sessionId) "SessionId must hold a well-formed session identifier token."

        task {
            let! revokedInStore =
                match storeOpt with
                | Option.None -> Task.FromResult false
                | Some store ->
                    withStoreGateAsync gateOpt (fun () -> task {
                        let! recordOpt = store.Find sessionId |> Async.StartAsTask

                        match recordOpt with
                        | Some record ->
                            let revoked = SessionRecord.revoke now record
                            do! store.Put revoked.Id revoked |> Async.StartAsTask
                            return true
                        | Option.None -> return false
                    })

            let closedCount = connections.CloseSession sessionId
            return revokedInStore || closedCount > 0
        }

    /// Explicitly revoke `sessionId` at clock reading `now` in `store` and close all of `sessionId`'s connections in
    /// `connections`, leaving every other session's connections untouched. Returns `true` if a stored record was
    /// revoked or at least one open connection was closed.
    let revokeStoreSessionAsync
        (now: int64)
        (store: SessionStore)
        (connections: ConnectionRegister)
        (sessionId: SessionId)
        : Task<bool> =
        if obj.ReferenceEquals(connections, null) then
            nullArg (nameof connections)

        revokeInStoreAndCloseAsync Option.None now (Some store) connections sessionId

    /// Explicitly revoke `sessionId` at clock reading `now` on the host's configured `SessionStore` and close all of
    /// `sessionId`'s connections in the host's `ConnectionRegister`, leaving every other session's connections untouched.
    let revokeSessionByIdAsync (now: int64) (sessionId: SessionId) (services: IServiceProvider) : Task<bool> =
        let runtime = requireRuntimeFromServices services
        revokeInStoreAndCloseAsync (Some runtime.StoreGate) now runtime.Options.Store runtime.Connections sessionId

    /// Explicitly revoke `sessionId` during an HTTP request: marks `sessionId` revoked in `SessionStore`, closes all
    /// of `sessionId`'s registered connections FIRST, and—when `sessionId` is the current request's own session—deletes
    /// the session cookie and clears `HttpContext.Items` BEFORE the response is written. Another session is untouched.
    let revokeSessionAsync (sessionId: SessionId) (ctx: HttpContext) : Task<bool> =
        let runtime = requireRuntime ctx

        if not (SessionId.isValidId sessionId) then
            invalidArg (nameof sessionId) "SessionId must hold a well-formed session identifier token."

        task {
            let rawCookieIdOpt = tryCookieSessionId runtime ctx
            let cachedIdOpt = tryCachedSessionId ctx

            let isCurrentRequestSession =
                cachedIdOpt = Some sessionId || rawCookieIdOpt = Some sessionId

            let now = runtime.Options.Clock()

            let! affected =
                revokeInStoreAndCloseAsync
                    (Some runtime.StoreGate)
                    now
                    runtime.Options.Store
                    runtime.Connections
                    sessionId

            if isCurrentRequestSession then
                clearSessionCookieAndCache runtime ctx

            return affected
        }

    /// Revoke the current session record in `SessionStore`, close every registered connection of that session FIRST,
    /// then delete the session cookie and clear cached admission on `HttpContext.Items` BEFORE the response is written.
    let signOut (ctx: HttpContext) : Task =
        let runtime = requireRuntime ctx

        task {
            let sessionIdOpt =
                match tryCachedSessionId ctx with
                | Some id -> Some id
                | Option.None -> tryCookieSessionId runtime ctx

            match sessionIdOpt with
            | Some sessionId ->
                let now = runtime.Options.Clock()

                let! _ =
                    revokeInStoreAndCloseAsync
                        (Some runtime.StoreGate)
                        now
                        runtime.Options.Store
                        runtime.Connections
                        sessionId

                ()
            | Option.None -> ()

            clearSessionCookieAndCache runtime ctx
        }
        :> Task

    let private sweepCoreAsync
        (gateOpt: SemaphoreSlim option)
        (now: int64)
        (store: SessionStore)
        (connections: ConnectionRegister)
        : Task<unit> =
        if obj.ReferenceEquals(connections, null) then
            nullArg (nameof connections)

        task {
            let activeSessions = connections.ActiveSessions()

            for sessionId in activeSessions do
                if connections.HasConnections sessionId then
                    let! shouldClose =
                        withStoreGateAsync gateOpt (fun () -> task {
                            let! recordOpt = store.Find sessionId |> Async.StartAsTask

                            if not (connections.HasConnections sessionId) then
                                return false
                            else
                                let usedRecordOpt =
                                    recordOpt
                                    |> Option.map (fun r ->
                                        if now > r.LastUsedAt then
                                            SessionRecord.recordUse now r
                                        else
                                            r)

                                match
                                    Session.decide now (Credential.Session sessionId) usedRecordOpt, usedRecordOpt
                                with
                                | (Decision.Admitted _ | Decision.Anonymous _), Some updated ->
                                    do! store.Put updated.Id updated |> Async.StartAsTask
                                    return false
                                | _ -> return true
                        })

                    if shouldClose then
                        connections.CloseSession sessionId |> ignore
        }

    /// Sweep every session that currently holds an open connection in `connections` against `store` at clock reading
    /// `now`: closes all connections of any session that is missing, replaced, revoked, or at/past `ExpiresAt`, and
    /// records active use (`SessionRecord.recordUse`, leaving `ExpiresAt` unchanged) for every still-standing session
    /// so an active watcher is not ended by `IdleLimit` while `ExpiresAt` still terminates the session.
    let sweepStoreAsync (now: int64) (store: SessionStore) (connections: ConnectionRegister) : Task<unit> =
        sweepCoreAsync Option.None now store connections

    /// Sweep every session that currently holds an open connection on the host at clock reading `now`.
    let sweepAsync (now: int64) (services: IServiceProvider) : Task<unit> =
        let runtime = requireRuntimeFromServices services

        match runtime.Options.Store with
        | Some store -> sweepCoreAsync (Some runtime.StoreGate) now store runtime.Connections
        | Option.None -> Task.FromResult()

    /// Synchronous convenience wrapper over `sweepAsync` at clock reading `now`.
    let sweep (now: int64) (services: IServiceProvider) : unit =
        (sweepAsync now services).GetAwaiter().GetResult()

    let private checkActiveForPushAsync
        (gateOpt: SemaphoreSlim option)
        (now: int64)
        (store: SessionStore)
        (connections: ConnectionRegister)
        (sessionId: SessionId)
        : Task<bool> =
        if obj.ReferenceEquals(connections, null) then
            nullArg (nameof connections)

        if not (SessionId.isValidId sessionId) then
            Task.FromResult false
        else
            task {
                let! stillActive =
                    withStoreGateAsync gateOpt (fun () -> task {
                        let! recordOpt = store.Find sessionId |> Async.StartAsTask
                        let hasOpenConnection = connections.HasConnections sessionId

                        let effectiveRecordOpt =
                            if hasOpenConnection then
                                recordOpt
                                |> Option.map (fun r ->
                                    if now > r.LastUsedAt then
                                        SessionRecord.recordUse now r
                                    else
                                        r)
                            else
                                recordOpt

                        match Session.decide now (Credential.Session sessionId) effectiveRecordOpt with
                        | Decision.Admitted _
                        | Decision.Anonymous _ -> return true
                        | Decision.Refused _ -> return false
                    })

                if not stillActive then
                    connections.CloseSession sessionId |> ignore

                return stillActive
            }

    /// Check before pushing a server frame at clock reading `now` whether `sessionId` still stands in `store`:
    /// returns `true` when active, or immediately closes any registered connections for `sessionId` in `connections`
    /// and returns `false` when unknown, replaced, revoked, or expired (or idle with no registered open connection).
    let canPushStoreAsync
        (now: int64)
        (store: SessionStore)
        (connections: ConnectionRegister)
        (sessionId: SessionId)
        : Task<bool> =
        checkActiveForPushAsync Option.None now store connections sessionId

    /// Synchronous convenience wrapper over `canPushStoreAsync`.
    let canPushStore
        (now: int64)
        (store: SessionStore)
        (connections: ConnectionRegister)
        (sessionId: SessionId)
        : bool =
        (canPushStoreAsync now store connections sessionId).GetAwaiter().GetResult()

    /// Check before pushing a server frame at clock reading `now` whether `sessionId` still stands on the host,
    /// closing its registered connections immediately and returning `false` when it has ended between sweeps.
    let canPushAsync (now: int64) (sessionId: SessionId) (services: IServiceProvider) : Task<bool> =
        let runtime = requireRuntimeFromServices services

        match runtime.Options.Store with
        | Some store -> checkActiveForPushAsync (Some runtime.StoreGate) now store runtime.Connections sessionId
        | Option.None ->
            runtime.Connections.CloseSession sessionId |> ignore
            Task.FromResult false

    /// Synchronous convenience wrapper over `canPushAsync`.
    let canPush (now: int64) (sessionId: SessionId) (services: IServiceProvider) : bool =
        (canPushAsync now sessionId services).GetAwaiter().GetResult()

    /// Alias for `canPushAsync`: check whether `sessionId` still stands at `now`, closing its connections immediately if not.
    let isSessionActiveAsync (now: int64) (sessionId: SessionId) (services: IServiceProvider) : Task<bool> =
        canPushAsync now sessionId services

    /// Alias for `canPush`: check whether `sessionId` still stands at `now`, closing its connections immediately if not.
    let isSessionActive (now: int64) (sessionId: SessionId) (services: IServiceProvider) : bool =
        canPush now sessionId services

    /// Complete `POST` sign-out handler: enforces `POST`, cross-site `Sec-Fetch-Site` and `Origin` checks, an active
    /// session (`401` if unknown), and constant-time form anti-forgery verification (`403` if missing or forged), then
    /// revokes the session, clears the cookie, and answers `204 No Content`.
    let handleSignOut (ctx: HttpContext) : Task =
        let runtime = requireRuntime ctx

        task {
            if not (HttpMethods.IsPost ctx.Request.Method) then
                writeOpaqueRefusal ctx StatusCodes.Status403Forbidden "sign-out requires POST"
            else
                match checkCrossSiteHeaders runtime ctx with
                | Error why -> writeOpaqueRefusal ctx StatusCodes.Status403Forbidden why
                | Ok() ->
                    let! state = evaluateOnceAsync runtime ctx

                    match state.Decision with
                    | Decision.Refused reason ->
                        writeOpaqueRefusal ctx StatusCodes.Status401Unauthorized (describeRefusal reason)
                    | Decision.Admitted _
                    | Decision.Anonymous _ ->
                        let! csrfCheck = verifyFormTokenAsync runtime state true ctx

                        match csrfCheck with
                        | Error(code, why) -> writeOpaqueRefusal ctx code why
                        | Ok() ->
                            do! signOut ctx
                            ctx.Response.StatusCode <- StatusCodes.Status204NoContent
        }
        :> Task

    let internal invokeMiddleware (runtime: SessionRuntime) (next: RequestDelegate) (ctx: HttpContext) : Task =
        task {
            let pathText =
                if ctx.Request.Path.HasValue then
                    ctx.Request.Path.Value
                else
                    "/"

            let matchedRule =
                AdapterConfig.tryMatchNormalizedRule runtime.NormalizedPaths pathText

            let isFormProtected =
                AdapterConfig.matchesAnyNormalizedPrefix runtime.NormalizedFormPaths pathText

            let isSignInCallback =
                runtime.Classification = ConfigClassification.Configured
                && AdapterConfig.matchesAnyNormalizedPrefix runtime.NormalizedSignInCallbacks pathText

            let isStateChanging = not (isSafeReadMethod ctx.Request.Method)

            match matchedRule with
            | Option.None when not isSignInCallback && not (isStateChanging && isFormProtected) -> do! next.Invoke ctx
            | _ ->
                let crossSiteResult =
                    if isStateChanging then
                        checkCrossSiteHeaders runtime ctx
                    else
                        Ok()

                match crossSiteResult with
                | Error why -> writeOpaqueRefusal ctx StatusCodes.Status403Forbidden why
                | Ok() ->
                    let! initialState = evaluateOnceAsync runtime ctx

                    if isSignInCallback then
                        match initialState.Decision with
                        | Decision.Refused Refusal.Malformed ->
                            writeOpaqueRefusal ctx StatusCodes.Status401Unauthorized (describeRefusal Refusal.Malformed)
                        | _ -> do! next.Invoke ctx
                    else
                        let! accessVerdict =
                            match matchedRule with
                            | Option.None ->
                                match initialState.Decision with
                                | Decision.Admitted _
                                | Decision.Anonymous _ -> Task.FromResult(Ok initialState)
                                | Decision.Refused reason ->
                                    Task.FromResult(Error(StatusCodes.Status401Unauthorized, describeRefusal reason))
                            | Some rule ->
                                match rule.Access with
                                | PathAccess.RequireSignedIn ->
                                    if runtime.Classification = ConfigClassification.SessionsOnly then
                                        match initialState.Decision with
                                        | Decision.Refused reason ->
                                            Task.FromResult(
                                                Error(
                                                    StatusCodes.Status401Unauthorized,
                                                    sprintf
                                                        "RequireSignedIn path closed under SessionsOnly (%s)"
                                                        (describeRefusal reason)
                                                )
                                            )
                                        | Decision.Anonymous _
                                        | Decision.Admitted _ ->
                                            Task.FromResult(
                                                Error(
                                                    StatusCodes.Status403Forbidden,
                                                    "RequireSignedIn path closed under SessionsOnly"
                                                )
                                            )
                                    else
                                        match initialState.Decision with
                                        | Decision.Admitted _ -> Task.FromResult(Ok initialState)
                                        | Decision.Anonymous _ ->
                                            Task.FromResult(
                                                Error(
                                                    StatusCodes.Status403Forbidden,
                                                    "anonymous session not permitted on RequireSignedIn path"
                                                )
                                            )
                                        | Decision.Refused reason ->
                                            Task.FromResult(
                                                Error(StatusCodes.Status401Unauthorized, describeRefusal reason)
                                            )
                                | PathAccess.RequireSession ->
                                    match initialState.Decision with
                                    | Decision.Admitted _
                                    | Decision.Anonymous _ -> Task.FromResult(Ok initialState)
                                    | Decision.Refused reason ->
                                        Task.FromResult(
                                            Error(StatusCodes.Status401Unauthorized, describeRefusal reason)
                                        )
                                | PathAccess.AllowAnonymousSession ->
                                    match initialState.Decision with
                                    | Decision.Admitted _
                                    | Decision.Anonymous _ -> Task.FromResult(Ok initialState)
                                    | Decision.Refused Refusal.Malformed ->
                                        Task.FromResult(
                                            Error(StatusCodes.Status401Unauthorized, describeRefusal Refusal.Malformed)
                                        )
                                    | Decision.Refused reason ->
                                        if
                                            isSafeNavigationMethod ctx.Request.Method && runtime.Options.Store.IsSome
                                        then
                                            task {
                                                let! issued =
                                                    issueAnonymousAsync runtime runtime.Options.Store.Value ctx

                                                return Ok issued
                                            }
                                        else
                                            Task.FromResult(
                                                Error(StatusCodes.Status401Unauthorized, describeRefusal reason)
                                            )

                        match accessVerdict with
                        | Error(code, why) -> writeOpaqueRefusal ctx code why
                        | Ok activeState ->
                            if isStateChanging && (ctx.Request.HasFormContentType || isFormProtected) then
                                let! csrfResult = verifyFormTokenAsync runtime activeState isFormProtected ctx

                                match csrfResult with
                                | Error(code, why) -> writeOpaqueRefusal ctx code why
                                | Ok() -> do! next.Invoke ctx
                            else
                                do! next.Invoke ctx
        }
        :> Task

    /// Startup filter ensuring `AdapterOptions` is classified, logged to `ILogger`, and rejected before the host binds a port when `Invalid`.
    type private SessionStartupFilter(runtime: SessionRuntime) =
        interface IStartupFilter with
            member _.Configure(next: Action<IApplicationBuilder>) : Action<IApplicationBuilder> =
                Action<IApplicationBuilder>(fun app ->
                    ensureValidatedAndLogged runtime app.ApplicationServices
                    next.Invoke app)

    /// Register `Fuaran.Identity.AspNetCore` services and startup configuration validation on `services`.
    let add (options: AdapterOptions) (services: IServiceCollection) : IServiceCollection =
        if isNull services then
            nullArg (nameof services)

        let runtime = buildRuntime options
        services.AddSingleton<SessionRuntime>(runtime) |> ignore
        services.AddSingleton<ConnectionRegister>(runtime.Connections) |> ignore

        services.AddTransient<IStartupFilter>(fun _ -> SessionStartupFilter(runtime) :> IStartupFilter)
        |> ignore

        services

    /// Add the `Fuaran.Identity.AspNetCore` session, cross-site, and anti-forgery middleware to `app`.
    let useMiddleware (app: IApplicationBuilder) : IApplicationBuilder =
        if isNull app then
            nullArg (nameof app)

        let runtime =
            match app.ApplicationServices.GetService(typeof<SessionRuntime>) with
            | :? SessionRuntime as r -> r
            | _ ->
                invalidOp
                    "Fuaran.Identity.AspNetCore is not registered on this host; call AddFuaranIdentitySessions on IServiceCollection before UseFuaranIdentitySessions."

        ensureValidatedAndLogged runtime app.ApplicationServices

        app.Use(
            Func<RequestDelegate, RequestDelegate>(fun next ->
                RequestDelegate(fun ctx -> invokeMiddleware runtime next ctx))
        )

/// `IServiceCollection` extension methods for `Fuaran.Identity.AspNetCore`.
[<Extension>]
type FuaranIdentityServiceCollectionExtensions =

    /// Register `Fuaran.Identity.AspNetCore` cookie session management and startup configuration classification.
    [<Extension>]
    static member AddFuaranIdentitySessions
        (services: IServiceCollection, options: AdapterOptions)
        : IServiceCollection =
        SessionAdapter.add options services

/// `IApplicationBuilder` extension methods for `Fuaran.Identity.AspNetCore`.
[<Extension>]
type FuaranIdentityApplicationBuilderExtensions =

    /// Add `Fuaran.Identity.AspNetCore` session, path-access, cross-site, and form anti-forgery middleware to the pipeline.
    [<Extension>]
    static member UseFuaranIdentitySessions(app: IApplicationBuilder) : IApplicationBuilder =
        SessionAdapter.useMiddleware app
