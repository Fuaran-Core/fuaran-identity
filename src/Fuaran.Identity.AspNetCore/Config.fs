// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

namespace Fuaran.Identity.AspNetCore

open System
open Fuaran.Identity

/// Access rule declared by a host for a guarded URL path prefix.
[<RequireQualifiedAccess>]
type PathAccess =
    /// Admits an existing signed-in or anonymous session, and on safe navigation requests (`GET` or `HEAD`)
    /// issues a fresh anonymous visitor session when no usable session is presented. State-changing requests
    /// without an active session are refused (`401`).
    | AllowAnonymousSession
    /// Admits an existing signed-in or anonymous session without issuing a new session when none or an
    /// unusable session is presented.
    | RequireSession
    /// Admits only an authenticated `Decision.Admitted` subject. Under `SessionsOnly` mode every path with
    /// this rule fails closed; an unauthenticated request answers `401` and an anonymous session answers `403`.
    | RequireSignedIn

/// One guarded URL path prefix and its required session access mode.
type PathRule = {
    /// Relative URL path prefix starting with `'/'` (matched on path-segment boundaries, longest prefix wins).
    Prefix: string
    /// Session access requirement for requests matching `Prefix`.
    Access: PathAccess
}

/// Constructors for `PathRule`.
module PathRule =

    /// Guard `prefix` as `PathAccess.AllowAnonymousSession`.
    let allowAnonymous (prefix: string) : PathRule = {
        Prefix = prefix
        Access = PathAccess.AllowAnonymousSession
    }

    /// Guard `prefix` as `PathAccess.RequireSession`.
    let requireSession (prefix: string) : PathRule = {
        Prefix = prefix
        Access = PathAccess.RequireSession
    }

    /// Guard `prefix` as `PathAccess.RequireSignedIn`.
    let requireSignedIn (prefix: string) : PathRule = {
        Prefix = prefix
        Access = PathAccess.RequireSignedIn
    }

/// Declaration of sign-in capability on the host. When absent (`None` on `AdapterOptions`), the adapter
/// runs in `SessionsOnly` mode and closes every `PathAccess.RequireSignedIn` path. When present (`Some`),
/// every field must be valid or startup fails before binding a port.
type SignInOptions = {
    /// Non-empty identifier of the sign-in authority or stand-in flow configured on this host.
    Issuer: string
    /// Relative callback or completion path starting with `'/'`.
    CallbackPath: string
}

/// Notification emitted at sign-in when a newly issued session replaces a prior active session on the same client.
/// Carries only the ended and started session identifiers and zero application state.
type SessionReplacement = {
    /// Identifier of the session that ended at sign-in.
    EndedSessionId: SessionId
    /// Identifier of the newly minted signed-in session that replaced it.
    StartedSessionId: SessionId
}

/// Host-supplied configuration for the ASP.NET Core cookie session adapter.
type AdapterOptions = {
    /// Session record store witness (`None` is valid only when neither guarded paths nor sign-in are declared).
    Store: SessionStore option
    /// Optional sign-in capability declaration (`None` selects `SessionsOnly` mode).
    SignIn: SignInOptions option
    /// Name of the HTTP session cookie (default `"fuaran-session"`).
    CookieName: string
    /// Name of the HTML form field carrying the per-session anti-forgery token (default `"__fuaran_csrf"`).
    AntiForgeryFieldName: string
    /// Maximum idle span in the host clock's units; must be strictly positive and at most `AbsoluteLimit`.
    IdleLimit: int64
    /// Absolute session lifetime in the host clock's units; must be strictly positive.
    AbsoluteLimit: int64
    /// Explicit clock function returning the current reading in the host's chosen integer unit.
    Clock: unit -> int64
    /// Guarded path prefixes enforced by the middleware (longest matching segment prefix wins).
    Paths: PathRule list
    /// State-changing path prefixes that always require a form body carrying `AntiForgeryFieldName` (such as sign-out).
    FormProtectedPaths: string list
    /// Additional allowed request origins (`http://` or `https://`) beyond the request's own scheme and host.
    AllowedOrigins: string list
    /// Optional 32-byte key used to derive per-session anti-forgery form tokens; defaults to fresh cryptographic bytes.
    CsrfSecret: byte[] option
    /// Optional in-process register of open live connections; defaults to a fresh `ConnectionRegister` per host when `None`.
    Connections: ConnectionRegister option
    /// Optional hook invoked at sign-in when a newly issued session replaces an active prior session on the same client.
    OnSessionReplaced: (SessionReplacement -> unit) option
}

/// Total classification of a host's `AdapterOptions`.
[<RequireQualifiedAccess>]
type ConfigClassification =
    /// Store, limits, cookie settings, and sign-in capability are all validly configured.
    | Configured
    /// Valid session settings with no sign-in capability declared; every `RequireSignedIn` path fails closed.
    | SessionsOnly
    /// Non-empty list of configuration defects; stops the host before it binds a port.
    | Invalid of defects: string list

/// Pure configuration normalization, path matching, and total classification functions.
module AdapterConfig =

    /// Default cookie name (`"fuaran-session"`).
    [<Literal>]
    let DefaultCookieName = "fuaran-session"

    /// Default anti-forgery form field name (`"__fuaran_csrf"`).
    [<Literal>]
    let DefaultAntiForgeryFieldName = "__fuaran_csrf"

    /// Default idle limit in milliseconds (30 minutes).
    [<Literal>]
    let DefaultIdleLimitMs = 1_800_000L

    /// Default absolute session lifetime in milliseconds (24 hours).
    [<Literal>]
    let DefaultAbsoluteLimitMs = 86_400_000L

    /// Baseline `AdapterOptions` with closed defaults (`Store = None`, `SignIn = None`, `Paths = []`).
    let defaults: AdapterOptions = {
        Store = Option.None
        SignIn = Option.None
        CookieName = DefaultCookieName
        AntiForgeryFieldName = DefaultAntiForgeryFieldName
        IdleLimit = DefaultIdleLimitMs
        AbsoluteLimit = DefaultAbsoluteLimitMs
        Clock = fun () -> DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()
        Paths = []
        FormProtectedPaths = []
        AllowedOrigins = []
        CsrfSecret = Option.None
        Connections = Option.None
        OnSessionReplaced = Option.None
    }

    let private isRfc6265CookieTokenChar (c: char) : bool =
        let code = int c

        if code <= 0x20 || code >= 0x7F then
            false
        else
            match c with
            | '('
            | ')'
            | '<'
            | '>'
            | '@'
            | ','
            | ';'
            | ':'
            | '\\'
            | '"'
            | '/'
            | '['
            | ']'
            | '?'
            | '='
            | '{'
            | '}' -> false
            | _ -> true

    /// Whether `name` is a non-empty RFC 6265 cookie-name token.
    let isValidCookieName (name: string) : bool =
        if String.IsNullOrWhiteSpace name then
            false
        else
            let mutable i = 0
            let mutable ok = true

            while i < name.Length && ok do
                if not (isRfc6265CookieTokenChar name.[i]) then
                    ok <- false

                i <- i + 1

            ok

    /// Normalize a URL path prefix: requires leading `'/'`, forbids query/fragment/whitespace, and trims trailing `'/'` except on `"/"`.
    let normalizePathPrefix (raw: string) : Result<string, string> =
        if String.IsNullOrWhiteSpace raw then
            Error "path prefix must not be empty or whitespace"
        else
            let trimmed = raw.Trim()

            if trimmed <> raw then
                Error(sprintf "path prefix '%s' must not have leading or trailing whitespace" raw)
            elif not (trimmed.StartsWith("/", StringComparison.Ordinal)) then
                Error(sprintf "path prefix '%s' must start with '/'" raw)
            elif trimmed.IndexOfAny([| '?'; '#' |]) >= 0 then
                Error(sprintf "path prefix '%s' must not contain a query string or fragment" raw)
            elif trimmed.Contains "//" then
                Error(sprintf "path prefix '%s' must not contain empty '//' segments" raw)
            elif trimmed.Length > 1 && trimmed.EndsWith("/", StringComparison.Ordinal) then
                Ok(trimmed.TrimEnd '/')
            else
                Ok trimmed

    /// Normalize an HTTP or HTTPS origin (`scheme://host[:port]`, omitting default ports 80 and 443).
    let normalizeOrigin (raw: string) : Result<string, string> =
        if String.IsNullOrWhiteSpace raw then
            Error "origin must not be empty"
        else
            let trimmed = raw.Trim()

            if String.Equals(trimmed, "null", StringComparison.OrdinalIgnoreCase) then
                Error "origin 'null' is not a valid HTTP(S) origin"
            else
                match Uri.TryCreate(trimmed, UriKind.Absolute) with
                | false, _ -> Error(sprintf "origin '%s' is not a valid absolute URI" raw)
                | true, uri ->
                    let scheme = uri.Scheme.ToLowerInvariant()

                    if scheme <> "http" && scheme <> "https" then
                        Error(sprintf "origin '%s' must use http or https scheme" raw)
                    elif not (String.IsNullOrEmpty uri.UserInfo) then
                        Error(sprintf "origin '%s' must not include userinfo" raw)
                    elif not (String.IsNullOrEmpty uri.Query) || not (String.IsNullOrEmpty uri.Fragment) then
                        Error(sprintf "origin '%s' must not include query or fragment" raw)
                    elif uri.AbsolutePath <> "/" || trimmed.EndsWith("/", StringComparison.Ordinal) then
                        Error(sprintf "origin '%s' must not include a path component" raw)
                    else
                        let host = uri.IdnHost.ToLowerInvariant()

                        let formattedHost =
                            if host.Contains ":" && not (host.StartsWith("[", StringComparison.Ordinal)) then
                                "[" + host + "]"
                            else
                                host

                        if uri.IsDefaultPort then
                            Ok(sprintf "%s://%s" scheme formattedHost)
                        else
                            Ok(sprintf "%s://%s:%d" scheme formattedHost uri.Port)

    let private segmentPrefixScore (normalizedPrefix: string) (requestPath: string) : int option =
        let path =
            if String.IsNullOrEmpty requestPath then
                "/"
            else
                requestPath

        if normalizedPrefix = "/" then
            if path.StartsWith("/", StringComparison.Ordinal) then
                Some 0
            else
                Option.None
        elif
            path.StartsWith(normalizedPrefix, StringComparison.OrdinalIgnoreCase)
            && (path.Length = normalizedPrefix.Length || path.[normalizedPrefix.Length] = '/')
        then
            Some normalizedPrefix.Length
        else
            Option.None

    /// Match `requestPath` against normalized `PathRule` entries on segment boundaries, choosing the longest matching prefix.
    let tryMatchNormalizedRule (normalizedRules: (string * PathRule) list) (requestPath: string) : PathRule option =
        let mutable bestScore = -1
        let mutable bestRule = Option.None

        for (normPrefix, rule) in normalizedRules do
            match segmentPrefixScore normPrefix requestPath with
            | Some score when score > bestScore ->
                bestScore <- score
                bestRule <- Some rule
            | _ -> ()

        bestRule

    /// Match `requestPath` against `rules` on segment boundaries, choosing the longest matching valid prefix.
    let tryMatchRule (rules: PathRule list) (requestPath: string) : PathRule option =
        let normalized =
            rules
            |> List.choose (fun r ->
                match normalizePathPrefix r.Prefix with
                | Ok p -> Some(p, r)
                | Error _ -> Option.None)

        tryMatchNormalizedRule normalized requestPath

    /// Whether `requestPath` matches any normalized prefix in `normalizedPrefixes` on a path-segment boundary.
    let matchesAnyNormalizedPrefix (normalizedPrefixes: string list) (requestPath: string) : bool =
        normalizedPrefixes
        |> List.exists (fun p -> (segmentPrefixScore p requestPath).IsSome)

    /// Total classifier mapping `AdapterOptions` to `Configured`, `SessionsOnly`, or `Invalid` with every defect collected.
    let classify (options: AdapterOptions) : ConfigClassification =
        let defects = ResizeArray<string>()

        if not (isValidCookieName options.CookieName) then
            defects.Add "CookieName must be a non-empty RFC 6265 cookie-name token."

        if String.IsNullOrWhiteSpace options.AntiForgeryFieldName then
            defects.Add "AntiForgeryFieldName must not be empty or whitespace."

        if options.IdleLimit <= 0L then
            defects.Add(sprintf "IdleLimit (%d) must be greater than zero." options.IdleLimit)

        if options.AbsoluteLimit <= 0L then
            defects.Add(sprintf "AbsoluteLimit (%d) must be greater than zero." options.AbsoluteLimit)

        if
            options.IdleLimit > 0L
            && options.AbsoluteLimit > 0L
            && options.IdleLimit > options.AbsoluteLimit
        then
            defects.Add(
                sprintf "IdleLimit (%d) must not exceed AbsoluteLimit (%d)." options.IdleLimit options.AbsoluteLimit
            )

        if obj.ReferenceEquals(options.Clock, null) then
            defects.Add "Clock must not be null."

        match options.CsrfSecret with
        | Some key when isNull key || key.Length < 32 ->
            defects.Add "CsrfSecret, when supplied, must be at least 32 bytes."
        | _ -> ()

        if options.Store.IsNone && (not options.Paths.IsEmpty || options.SignIn.IsSome) then
            defects.Add "Store must be configured when guarded Paths or SignIn are declared."

        let seenPrefixes =
            System.Collections.Generic.HashSet<string>(StringComparer.OrdinalIgnoreCase)

        for rule in options.Paths do
            match normalizePathPrefix rule.Prefix with
            | Error why -> defects.Add(sprintf "Paths entry '%s' is invalid: %s." rule.Prefix why)
            | Ok norm ->
                if not (seenPrefixes.Add norm) then
                    defects.Add(sprintf "Paths declares duplicate prefix '%s'." norm)

        for protectedPath in options.FormProtectedPaths do
            match normalizePathPrefix protectedPath with
            | Error why -> defects.Add(sprintf "FormProtectedPaths entry '%s' is invalid: %s." protectedPath why)
            | Ok _ -> ()

        for origin in options.AllowedOrigins do
            match normalizeOrigin origin with
            | Error why -> defects.Add(sprintf "AllowedOrigins entry '%s' is invalid: %s." origin why)
            | Ok _ -> ()

        match options.SignIn with
        | Option.None -> ()
        | Some signIn ->
            if String.IsNullOrWhiteSpace signIn.Issuer then
                defects.Add "SignIn.Issuer must not be empty when SignIn is declared."

            match normalizePathPrefix signIn.CallbackPath with
            | Error why -> defects.Add(sprintf "SignIn.CallbackPath is invalid: %s." why)
            | Ok _ -> ()

        if defects.Count > 0 then
            ConfigClassification.Invalid(List.ofSeq defects)
        elif options.SignIn.IsSome then
            ConfigClassification.Configured
        else
            ConfigClassification.SessionsOnly

    /// Render the startup log line naming which of the three configuration classifications applies.
    let formatStartupLog (options: AdapterOptions) (classification: ConfigClassification) : string =
        match classification with
        | ConfigClassification.Configured ->
            let issuer = options.SignIn |> Option.map _.Issuer |> Option.defaultValue ""

            sprintf
                "Fuaran.Identity session adapter classification: Configured (cookie '%s', sign-in issuer '%s', %d guarded path prefix(es))."
                options.CookieName
                issuer
                options.Paths.Length
        | ConfigClassification.SessionsOnly ->
            sprintf
                "Fuaran.Identity session adapter classification: SessionsOnly (cookie '%s', no sign-in configured; every RequireSignedIn path is closed)."
                options.CookieName
        | ConfigClassification.Invalid defects ->
            sprintf
                "Fuaran.Identity session adapter classification: Invalid (%d defect(s): %s)."
                defects.Length
                (String.concat "; " defects)

    /// Render the startup exception message naming every configuration defect.
    let formatDefectsMessage (defects: string list) : string =
        let lines = defects |> List.map (sprintf "  - %s") |> String.concat "\n"

        sprintf
            "Fuaran.Identity.AspNetCore refused to start due to invalid session configuration (%d defect(s)):\n%s"
            defects.Length
            lines
