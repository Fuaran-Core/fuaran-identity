// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

namespace Fuaran.Identity.AspNetCore

open System
open System.Threading
open Fuaran.Identity

/// Thread-safe in-process register of open live-connection closers keyed by `SessionId`.
/// Holds plain `unit -> unit` closer functions and references zero transport types.
[<Sealed>]
type ConnectionRegister() =
    let syncRoot = obj ()
    let mutable nextEntryId = 0L
    let mutable table = Map.empty<SessionId, Map<int64, unit -> unit>>

    let unregister (sessionId: SessionId) (entryId: int64) : unit =
        lock syncRoot (fun () ->
            match Map.tryFind sessionId table with
            | Option.None -> ()
            | Some entries ->
                let remaining = Map.remove entryId entries

                if Map.isEmpty remaining then
                    table <- Map.remove sessionId table
                else
                    table <- Map.add sessionId remaining table)

    /// Record an open connection under `sessionId` with a `close` callback, returning an `IDisposable`
    /// that removes the entry when the connection closes on its own. Safe to call from multiple threads
    /// and safe to dispose re-entrantly from inside `close`.
    member _.Register(sessionId: SessionId, close: unit -> unit) : IDisposable =
        if not (SessionId.isValidId sessionId) then
            invalidArg (nameof sessionId) "SessionId must hold a well-formed session identifier token."

        if obj.ReferenceEquals(close, null) then
            nullArg (nameof close)

        let entryId =
            lock syncRoot (fun () ->
                let id = nextEntryId + 1L
                nextEntryId <- id

                let existing =
                    match Map.tryFind sessionId table with
                    | Some entries -> entries
                    | Option.None -> Map.empty

                table <- Map.add sessionId (Map.add id close existing) table
                id)

        let mutable disposed = 0

        { new IDisposable with
            member _.Dispose() =
                if Interlocked.Exchange(&disposed, 1) = 0 then
                    unregister sessionId entryId
        }

    /// Remove and close every connection currently registered under `sessionId`, leaving every other session's
    /// connections untouched. Closers are snapshotted and removed under the lock and invoked outside the lock
    /// in registration order, isolating per-closer exceptions so one failing closer cannot block the rest or deadlock
    /// re-entrant disposal. Returns the number of connections closed.
    member _.CloseSession(sessionId: SessionId) : int =
        let closers =
            lock syncRoot (fun () ->
                match Map.tryFind sessionId table with
                | Option.None -> []
                | Some entries ->
                    table <- Map.remove sessionId table
                    entries |> Map.toList |> List.map snd)

        for close in closers do
            try
                close ()
            with _ ->
                ()

        closers.Length

    /// Snapshot the session identifiers that currently hold at least one registered open connection.
    member _.ActiveSessions() : SessionId list =
        lock syncRoot (fun () -> table |> Map.toList |> List.map fst)

    /// Whether `sessionId` currently holds at least one registered open connection.
    member _.HasConnections(sessionId: SessionId) : bool =
        lock syncRoot (fun () -> Map.containsKey sessionId table)

    /// Number of open connections currently registered under `sessionId`.
    member _.CountForSession(sessionId: SessionId) : int =
        lock syncRoot (fun () ->
            match Map.tryFind sessionId table with
            | Some entries -> entries.Count
            | Option.None -> 0)

    /// Total number of open connections currently registered across all sessions.
    member _.Count: int =
        lock syncRoot (fun () ->
            let mutable total = 0

            for KeyValue(_, entries) in table do
                total <- total + entries.Count

            total)

/// Functional operations over `ConnectionRegister`.
module ConnectionRegister =

    /// Create a fresh, empty `ConnectionRegister`.
    let create () : ConnectionRegister = ConnectionRegister()

    /// Register an open connection under `sessionId` with `close`, returning an `IDisposable` that removes the record.
    let register (sessionId: SessionId) (close: unit -> unit) (register: ConnectionRegister) : IDisposable =
        if obj.ReferenceEquals(register, null) then
            nullArg (nameof register)

        register.Register(sessionId, close)

    /// Close and remove every connection registered under `sessionId`, returning the number of connections closed.
    let closeSession (sessionId: SessionId) (register: ConnectionRegister) : int =
        if obj.ReferenceEquals(register, null) then
            nullArg (nameof register)

        register.CloseSession sessionId

    /// Snapshot the session identifiers that currently hold at least one registered open connection.
    let activeSessions (register: ConnectionRegister) : SessionId list =
        if obj.ReferenceEquals(register, null) then
            nullArg (nameof register)

        register.ActiveSessions()

    /// Whether `sessionId` currently holds at least one registered open connection.
    let hasConnections (sessionId: SessionId) (register: ConnectionRegister) : bool =
        if obj.ReferenceEquals(register, null) then
            nullArg (nameof register)

        register.HasConnections sessionId

    /// Number of open connections currently registered under `sessionId`.
    let countForSession (sessionId: SessionId) (register: ConnectionRegister) : int =
        if obj.ReferenceEquals(register, null) then
            nullArg (nameof register)

        register.CountForSession sessionId

    /// Total number of open connections currently registered across all sessions.
    let count (register: ConnectionRegister) : int =
        if obj.ReferenceEquals(register, null) then
            nullArg (nameof register)

        register.Count
