// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Diametrical Ltd

namespace Fuaran.Identity

/// An opaque identifier for a sign-in flow's pending state (used from the external-provider stage onward).
type FlowId = FlowId of string

/// Operations for opaque pending-flow identifiers.
module FlowId =

    /// Maximum permitted UTF-16 code-unit length of a well-formed flow identifier.
    [<Literal>]
    let MaxLength = 256

    /// Whether raw text is a well-formed flow identifier (1..256 RFC 3986 unreserved ASCII characters).
    let isValid (text: string) : bool = Identifier.isValidToken text

    /// Whether a `FlowId` value holds a well-formed flow identifier token.
    let isValidId (FlowId text) : bool = Identifier.isValidToken text

    /// Construct a `FlowId` when `text` is well-formed, or `None` otherwise.
    let tryCreate (text: string) : FlowId option =
        if Identifier.isValidToken text then
            Some(FlowId text)
        else
            None

    /// Extract the underlying identifier string.
    let value (FlowId text) : string = text

/// Witness record for a keyed store: find by id, put, and remove.
/// Says nothing of how a durable store keeps records (DECISIONS.md D6).
type StoreWitness<'id, 'record> = {
    /// Look up the record stored under `id`, or `None` when no record exists for `id`.
    Find: 'id -> Async<'record option>
    /// Store or overwrite `record` under `id`.
    Put: 'id -> 'record -> Async<unit>
    /// Remove any record stored under `id` (idempotent when `id` is absent).
    Remove: 'id -> Async<unit>
}

/// Witness record seam for `SessionRecord` storage keyed by `SessionId` (`seam:identity-session-store`).
type SessionStore = StoreWitness<SessionId, SessionRecord>

/// Witness record seam for a sign-in flow's pending state keyed by `FlowId`, sharing the same `StoreWitness` shape.
type FlowStore<'state> = StoreWitness<FlowId, 'state>

/// Combined store seam pairing a `SessionStore` with a `FlowStore<'flow>` behind the same witness shape.
type IdentityStore<'flow> = {
    /// Store witness for active and revoked session records.
    Sessions: SessionStore
    /// Store witness for pending sign-in flow states (unused until external sign-in flows are wired).
    Flows: FlowStore<'flow>
}

/// Convenience helpers over `SessionStore`.
module SessionStore =

    /// Find a session record by `id`.
    let find (id: SessionId) (store: SessionStore) : Async<SessionRecord option> = store.Find id

    /// Store `record` under `record.Id`.
    let put (record: SessionRecord) (store: SessionStore) : Async<unit> = store.Put record.Id record

    /// Remove any session record under `id`.
    let remove (id: SessionId) (store: SessionStore) : Async<unit> = store.Remove id

/// Volatile, thread-safe in-memory implementations of `StoreWitness`, `SessionStore`, `FlowStore` and `IdentityStore`.
module MemoryStore =

    /// Create a fresh, empty in-memory `StoreWitness<'id, 'record>` backed by an immutable map under a lock.
    let create<'id, 'record when 'id: comparison> () : StoreWitness<'id, 'record> =
        let syncRoot = obj ()
        let mutable table = Map.empty<'id, 'record>

        {
            Find = fun id -> async { return lock syncRoot (fun () -> Map.tryFind id table) }
            Put = fun id record -> async { lock syncRoot (fun () -> table <- Map.add id record table) }
            Remove = fun id -> async { lock syncRoot (fun () -> table <- Map.remove id table) }
        }

    /// Create a fresh, empty in-memory `SessionStore`.
    let createSessions () : SessionStore = create<SessionId, SessionRecord> ()

    /// Create a fresh, empty in-memory `FlowStore<'state>`.
    let createFlows<'state> () : FlowStore<'state> = create<FlowId, 'state> ()

    /// Create a fresh, empty in-memory `IdentityStore<'flow>` holding both session and pending-flow stores.
    let createIdentity<'flow> () : IdentityStore<'flow> = {
        Sessions = createSessions ()
        Flows = createFlows<'flow> ()
    }
