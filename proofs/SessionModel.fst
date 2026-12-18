(*
   Copyright 2026 Diametrical Ltd

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*)

/// Formal model of the pure `Fuaran.Identity` session decision core (`src/Fuaran.Identity/Subject.fs` and
/// `src/Fuaran.Identity/Session.fs`), and machine-checked proofs of its four foundational properties:
///
///   1. `identity_no_credential`: missing, malformed, unconfigured bearer, or unknown/mismatched session credentials
///      always decide `DRefused` and never yield an admitted subject or an anonymous session.
///   2. `identity_revocation_wins`: a revoked session record is decided `DRefused RRevoked` on its matching valid
///      session credential (and never admits on any credential) at every clock reading regardless of `sr_expires_at`,
///      `sr_last_used_at`, or `sr_idle_limit`, and remains revoked across subsequent `record_use` transitions.
///   3. `identity_expiry_monotone`: a session record refused as `RExpired` (or at/past `sr_expires_at`) at clock `t1`
///      remains refused at every clock `t2 >= t1`, and `record_use` leaves `sr_expires_at` unchanged so live-connection
///      use never extends the absolute expiry limit.
///   4. `identity_forms_disjoint`: canonical subject formatting (`<issuer-utf16-length>:<issuer><id>`) is injective over
///      valid subjects, canonical anonymous session formatting (`anon:<id>`) is injective, the two images are strictly
///      disjoint and non-empty, and both round-trip through their parsers.
///
/// Text is represented as a list of UTF-16 code units (`list int`) so the model depends on `Prims` alone, matches .NET
/// and JavaScript `.Length` semantics on BMP and supplementary characters alike, and extracts cleanly under Custard to
/// both .NET and Fable with zero incomplete-match warnings and zero `admit` or `assume`.
module SessionModel

#set-options "--fuel 1 --ifuel 1"

(* ───────────────────────────────────────────────────────────────────
   Self-contained closed helper types (`Prims` only)
   ─────────────────────────────────────────────────────────────────── *)

/// F#: `'a option`.
type opt (a: Type0) =
  | ONone : opt a
  | OSome : item: a -> opt a

/// F#: `'a * 'b`.
type pair (a: Type0) (b: Type0) =
  | Pair : first: a -> second: b -> pair a b

/// UTF-16 code-unit sequence (`int c` for each UTF-16 code unit in a string).
type text = list int

/// Opaque session identifier text (`SessionId`).
type session_id = text

(* ───────────────────────────────────────────────────────────────────
   Total list and ASCII / decimal helpers
   ─────────────────────────────────────────────────────────────────── *)

let rec len (#a: Type0) (xs: list a) : Tot int (decreases xs) =
  match xs with
  | [] -> 0
  | _ :: rest -> 1 + len rest

let rec append (#a: Type0) (xs: list a) (ys: list a) : Tot (list a) (decreases xs) =
  match xs with
  | [] -> ys
  | x :: rest -> x :: append rest ys

let rec take (#a: Type0) (n: int) (xs: list a) : Tot (list a) (decreases xs) =
  if n <= 0 then []
  else
    match xs with
    | [] -> []
    | x :: rest -> x :: take (n - 1) rest

let rec drop (#a: Type0) (n: int) (xs: list a) : Tot (list a) (decreases xs) =
  if n <= 0 then xs
  else
    match xs with
    | [] -> []
    | _ :: rest -> drop (n - 1) rest

let hd_or_neg1 (cs: list int) : Tot int =
  match cs with
  | [] -> -1
  | c :: _ -> c

/// RFC 3986 unreserved ASCII (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`).
let is_unreserved_ascii (c: int) : Tot bool =
  (c >= 65 && c <= 90)
  || (c >= 97 && c <= 122)
  || (c >= 48 && c <= 57)
  || c = 45
  || c = 46
  || c = 95
  || c = 126

let rec for_all_unreserved (cs: list int) : Tot bool (decreases cs) =
  match cs with
  | [] -> true
  | c :: rest -> is_unreserved_ascii c && for_all_unreserved rest

/// Visible US-ASCII (`0x21..0x7E`, no whitespace or control characters).
let is_visible_ascii (c: int) : Tot bool =
  c >= 33 && c <= 126

let rec for_all_visible_ascii (cs: list int) : Tot bool (decreases cs) =
  match cs with
  | [] -> true
  | c :: rest -> is_visible_ascii c && for_all_visible_ascii rest

/// `SessionId.isValid`: 1..256 RFC 3986 unreserved ASCII characters.
let is_valid_session_id (id: session_id) : Tot bool =
  let n = len id in
  n >= 1 && n <= 256 && for_all_unreserved id

/// `Credential.isValidBearerToken`: 1..4096 visible US-ASCII characters (`0x21..0x7E`).
let is_valid_bearer_token (tok: text) : Tot bool =
  let n = len tok in
  n >= 1 && n <= 4096 && for_all_visible_ascii tok

let is_digit (c: int) : Tot bool =
  c >= 48 && c <= 57

let is_nonzero_digit (c: int) : Tot bool =
  c >= 49 && c <= 57

let rec all_digits (cs: list int) : Tot bool (decreases cs) =
  match cs with
  | [] -> true
  | c :: rest -> is_digit c && all_digits rest

/// Canonical base-10 ASCII digit formatting without leading zeros for positive integers.
let rec digits_loop (n: int) (acc: list int) : Tot (list int) (decreases (if n > 0 then n else 0)) =
  if n <= 0 then acc
  else
    let d = 48 + (n % 10) in
    let q = n / 10 in
    if q <= 0 then d :: acc
    else digits_loop q (d :: acc)

let digits_of_nat (n: int) : Tot (list int) =
  if n <= 0 then [48]
  else digits_loop n []

let rec val_loop (acc: int) (cs: list int) : Tot int (decreases cs) =
  match cs with
  | [] -> acc
  | c :: rest -> val_loop (acc * 10 + (c - 48)) rest

/// Split a UTF-16 code-unit sequence at its first ASCII colon (`':'` = 58).
let rec split_at_colon (cs: list int) : Tot (opt (pair (list int) (list int))) (decreases cs) =
  match cs with
  | [] -> ONone
  | c :: rest ->
    if c = 58 then OSome (Pair [] rest)
    else
      match split_at_colon rest with
      | ONone -> ONone
      | OSome p -> OSome (Pair (c :: p.first) p.second)

(* ───────────────────────────────────────────────────────────────────
   Domain types: Subject, PrincipalForm, Credential, SessionRecord,
   Refusal, Decision (`Subject.fs` and `Session.fs`)
   ─────────────────────────────────────────────────────────────────── *)

/// F#: `Fuaran.Identity.Subject`.
type subject = {
  s_issuer: text;
  s_id: text
}

/// F#: `Subject.isValid`.
let is_valid_subject (s: subject) : Tot bool =
  len s.s_issuer >= 1 && len s.s_id >= 1

/// F#: `Subject.tryCreate`.
let try_create_subject (issuer: text) (id: text) : Tot (opt subject) =
  let candidate = { s_issuer = issuer; s_id = id } in
  if is_valid_subject candidate then OSome candidate else ONone

/// F#: `SessionId.tryCreate`.
let try_create_session_id (raw: text) : Tot (opt session_id) =
  if is_valid_session_id raw then OSome raw else ONone

/// F#: `Subject.format` (`<issuer-utf16-length>:<issuer><id>`).
let format_subject (s: subject) : Tot text =
  append (digits_of_nat (len s.s_issuer)) (58 :: append s.s_issuer s.s_id)

/// F#: `Subject.tryParse`.
let try_parse_subject (cs: text) : Tot (opt subject) =
  let total_len = len cs in
  let c0 = hd_or_neg1 cs in
  if total_len < 4 || c0 < 49 || c0 > 57 then ONone
  else
    match split_at_colon cs with
    | ONone -> ONone
    | OSome p ->
      let ds = p.first in
      let rest = p.second in
      if not (all_digits ds) then ONone
      else
        let issuer_len = val_loop 0 ds in
        let rest_len = len rest in
        if issuer_len < 1 || issuer_len >= rest_len then ONone
        else
          OSome {
            s_issuer = take issuer_len rest;
            s_id = drop issuer_len rest
          }

/// F#: `SessionId.formatAnonymous` (`anon:<id>`).
let format_anonymous (id: session_id) : Tot text =
  97 :: 110 :: 111 :: 110 :: 58 :: id

/// F#: `SessionId.tryParseAnonymous`.
let try_parse_anonymous (cs: text) : Tot (opt session_id) =
  match cs with
  | c0 :: c1 :: c2 :: c3 :: c4 :: rest ->
    if c0 = 97 && c1 = 110 && c2 = 111 && c3 = 110 && c4 = 58 && is_valid_session_id rest then
      OSome rest
    else
      ONone
  | _ -> ONone

/// F#: `Fuaran.Identity.PrincipalForm`.
type principal_form =
  | PSubject : subject: subject -> principal_form
  | PAnonymous : session: session_id -> principal_form

let is_valid_principal (p: principal_form) : Tot bool =
  match p with
  | PSubject s -> is_valid_subject s
  | PAnonymous id -> is_valid_session_id id

/// F#: `PrincipalForm.format`.
let format_principal (p: principal_form) : Tot text =
  match p with
  | PSubject s -> format_subject s
  | PAnonymous id -> format_anonymous id

/// F#: `PrincipalForm.tryParse`.
let try_parse_principal (cs: text) : Tot (opt principal_form) =
  match cs with
  | [] -> ONone
  | c0 :: _ ->
    if c0 >= 49 && c0 <= 57 then
      match try_parse_subject cs with
      | OSome s -> OSome (PSubject s)
      | ONone -> ONone
    else if c0 = 97 then
      match try_parse_anonymous cs with
      | OSome id -> OSome (PAnonymous id)
      | ONone -> ONone
    else
      ONone

/// F#: `Fuaran.Identity.Credential`.
type credential =
  | CNone : credential
  | CSession : id: session_id -> credential
  | CBearer : token: text -> credential
  | CMalformed : credential

/// F#: `Credential.parseSession`.
let parse_session (raw: opt text) : Tot credential =
  match raw with
  | ONone -> CNone
  | OSome value ->
    if is_valid_session_id value then CSession value
    else CMalformed

/// F#: `Credential.parseBearer`.
let parse_bearer (raw: opt text) : Tot credential =
  match raw with
  | ONone -> CNone
  | OSome value ->
    if is_valid_bearer_token value then CBearer value
    else CMalformed

/// F#: `Fuaran.Identity.SessionMethod`.
type session_method =
  | MAnonymous : session_method
  | MOidc : session_method
  | MLink : session_method
  | MPasskey : session_method
  | MCustom : name: text -> session_method

/// F#: `Fuaran.Identity.SessionRecord`.
type session_record = {
  sr_id: session_id;
  sr_subject: opt subject;
  sr_method: session_method;
  sr_issued_at: int;
  sr_expires_at: int;
  sr_last_used_at: int;
  sr_idle_limit: int;
  sr_revoked: bool;
  sr_replaced: opt session_id
}

/// F#: `SessionRecord.issue`.
let issue
  (id: session_id)
  (subj: opt subject)
  (method_used: session_method)
  (expires_at: int)
  (idle_limit: int)
  (now: int)
  : Tot session_record =
  {
    sr_id = id;
    sr_subject = subj;
    sr_method = method_used;
    sr_issued_at = now;
    sr_expires_at = expires_at;
    sr_last_used_at = now;
    sr_idle_limit = idle_limit;
    sr_revoked = false;
    sr_replaced = ONone
  }

/// F#: `SessionRecord.issueAnonymous`.
let issue_anonymous (id: session_id) (expires_at: int) (idle_limit: int) (now: int) : Tot session_record =
  issue id ONone MAnonymous expires_at idle_limit now

/// F#: `SessionRecord.recordUse`.
let record_use (now: int) (r: session_record) : Tot session_record =
  { r with sr_last_used_at = now }

/// F#: `SessionRecord.replace`.
let replace
  (new_id: session_id)
  (subj: opt subject)
  (method_used: session_method)
  (expires_at: int)
  (idle_limit: int)
  (now: int)
  (previous: session_record)
  : Tot session_record =
  {
    sr_id = new_id;
    sr_subject = subj;
    sr_method = method_used;
    sr_issued_at = now;
    sr_expires_at = expires_at;
    sr_last_used_at = now;
    sr_idle_limit = idle_limit;
    sr_revoked = false;
    sr_replaced = OSome previous.sr_id
  }

/// F#: `SessionRecord.revoke`.
let revoke (_now: int) (r: session_record) : Tot session_record =
  { r with sr_revoked = true }

/// F#: `Fuaran.Identity.Refusal` (all six closed refusal reasons).
type refusal =
  | RNonePresented : refusal
  | RMalformed : refusal
  | RUnknown : refusal
  | RRevoked : refusal
  | RExpired : refusal
  | RIdle : refusal

/// F#: `Fuaran.Identity.Decision`.
type decision =
  | DAdmitted : subject: subject -> decision
  | DAnonymous : session: session_id -> decision
  | DRefused : reason: refusal -> decision

let is_refused (d: decision) : Tot bool =
  match d with
  | DRefused _ -> true
  | DAdmitted _ -> false
  | DAnonymous _ -> false

/// F#: `Session.isIdle` (exact mathematical integer relation `idleLimit <= 0 || now >= lastUsedAt + idleLimit`).
let is_idle (now: int) (last_used_at: int) (idle_limit: int) : Tot bool =
  idle_limit <= 0 || now >= last_used_at + idle_limit

/// F#: `Session.decide`.
let decide (now: int) (cred: credential) (record: opt session_record) : Tot decision =
  match cred with
  | CNone -> DRefused RNonePresented
  | CMalformed -> DRefused RMalformed
  | CBearer tok ->
    if is_valid_bearer_token tok then DRefused RUnknown
    else DRefused RMalformed
  | CSession sid ->
    if not (is_valid_session_id sid) then DRefused RMalformed
    else
      match record with
      | ONone -> DRefused RUnknown
      | OSome r ->
        if r.sr_id <> sid then DRefused RUnknown
        else if r.sr_revoked then DRefused RRevoked
        else if now >= r.sr_expires_at then DRefused RExpired
        else if is_idle now r.sr_last_used_at r.sr_idle_limit then DRefused RIdle
        else
          match r.sr_subject with
          | ONone -> DAnonymous r.sr_id
          | OSome subj ->
            if is_valid_subject subj then DAdmitted subj
            else DRefused RMalformed

/// F#: `Decision.tryPrincipalForm`.
let try_principal_form (d: decision) : Tot (opt principal_form) =
  match d with
  | DAdmitted subj -> OSome (PSubject subj)
  | DAnonymous sid -> OSome (PAnonymous sid)
  | DRefused _ -> ONone

/// F#: `Decision.tryPrincipalString`.
let try_principal_string (d: decision) : Tot (opt text) =
  match d with
  | DAdmitted subj -> OSome (format_subject subj)
  | DAnonymous sid -> OSome (format_anonymous sid)
  | DRefused _ -> ONone

/// F#: `Decision.principalStringOrEmpty`.
let principal_string_or_empty (d: decision) : Tot text =
  match try_principal_string d with
  | OSome value -> value
  | ONone -> []

(* ───────────────────────────────────────────────────────────────────
   Theorem 1: `identity-no-credential`
   Missing, malformed, unconfigured bearer, or unknown/mismatched
   session credentials never yield Admitted or Anonymous.
   ─────────────────────────────────────────────────────────────────── *)

let no_credential_refused_none_presented (now: int) (record: opt session_record)
  : Lemma (ensures decide now CNone record == DRefused RNonePresented) =
  ()

let malformed_credential_refused_malformed (now: int) (record: opt session_record)
  : Lemma (ensures decide now CMalformed record == DRefused RMalformed) =
  ()

let bearer_credential_refused (now: int) (tok: text) (record: opt session_record)
  : Lemma (ensures
      is_refused (decide now (CBearer tok) record) == true /\
      (is_valid_bearer_token tok ==> decide now (CBearer tok) record == DRefused RUnknown) /\
      (not (is_valid_bearer_token tok) ==> decide now (CBearer tok) record == DRefused RMalformed)) =
  ()

let missing_record_refused (now: int) (sid: session_id)
  : Lemma (ensures
      is_refused (decide now (CSession sid) ONone) == true /\
      (is_valid_session_id sid ==> decide now (CSession sid) ONone == DRefused RUnknown) /\
      (not (is_valid_session_id sid) ==> decide now (CSession sid) ONone == DRefused RMalformed)) =
  ()

let mismatched_record_id_refused (now: int) (sid: session_id) (r: session_record)
  : Lemma
    (requires r.sr_id <> sid)
    (ensures
      is_refused (decide now (CSession sid) (OSome r)) == true /\
      (is_valid_session_id sid ==> decide now (CSession sid) (OSome r) == DRefused RUnknown)) =
  ()

let identity_no_credential (now: int) (cred: credential) (record: opt session_record)
  : Lemma
    (requires
      CNone? cred
      \/ CMalformed? cred
      \/ CBearer? cred
      \/ (CSession? cred /\ ONone? record)
      \/ (CSession? cred /\ OSome? record /\ (OSome?.item record).sr_id <> CSession?.id cred)
      \/ (CSession? cred /\ not (is_valid_session_id (CSession?.id cred))))
    (ensures
      is_refused (decide now cred record) == true /\
      not (DAdmitted? (decide now cred record)) /\
      not (DAnonymous? (decide now cred record)) /\
      principal_string_or_empty (decide now cred record) == []) =
  ()

(* ───────────────────────────────────────────────────────────────────
   Theorem 2: `identity-revocation-wins`
   A revoked record is refused at every clock reading regardless of
   absolute or idle limits, and stays revoked across `record_use`.
   ─────────────────────────────────────────────────────────────────── *)

let revoked_session_refused_revoked (now: int) (r: session_record)
  : Lemma
    (requires r.sr_revoked == true /\ is_valid_session_id r.sr_id == true)
    (ensures decide now (CSession r.sr_id) (OSome r) == DRefused RRevoked) =
  ()

let revoked_record_never_admits (now: int) (cred: credential) (r: session_record)
  : Lemma
    (requires r.sr_revoked == true)
    (ensures is_refused (decide now cred (OSome r)) == true) =
  ()

let revoke_then_use_stays_revoked (t_revoke: int) (t_use: int) (now: int) (r: session_record)
  : Lemma (ensures
      (revoke t_revoke r).sr_revoked == true /\
      (record_use t_use (revoke t_revoke r)).sr_revoked == true /\
      (is_valid_session_id r.sr_id ==>
        decide now (CSession r.sr_id) (OSome (record_use t_use (revoke t_revoke r))) == DRefused RRevoked)) =
  ()

let identity_revocation_wins (now: int) (cred: credential) (r: session_record)
  : Lemma
    (requires r.sr_revoked == true)
    (ensures
      is_refused (decide now cred (OSome r)) == true /\
      not (DAdmitted? (decide now cred (OSome r))) /\
      not (DAnonymous? (decide now cred (OSome r))) /\
      (is_valid_session_id r.sr_id /\ cred == CSession r.sr_id ==>
        decide now cred (OSome r) == DRefused RRevoked)) =
  ()

(* ───────────────────────────────────────────────────────────────────
   Theorem 3: `identity-expiry-monotone`
   A record refused as Expired (or at/past `sr_expires_at`) at `t1` is
   refused at every `t2 >= t1`, and `record_use` never moves
   `sr_expires_at`.
   ─────────────────────────────────────────────────────────────────── *)

let record_use_preserves_expires_at (t_use: int) (r: session_record)
  : Lemma (ensures
      (record_use t_use r).sr_expires_at == r.sr_expires_at /\
      (record_use t_use r).sr_id == r.sr_id /\
      (record_use t_use r).sr_subject == r.sr_subject /\
      (record_use t_use r).sr_revoked == r.sr_revoked) =
  ()

let expired_decision_monotone (t1: int) (t2: int) (cred: credential) (r: session_record)
  : Lemma
    (requires decide t1 cred (OSome r) == DRefused RExpired /\ t2 >= t1)
    (ensures decide t2 cred (OSome r) == DRefused RExpired) =
  ()

let expired_record_never_admits_later (t1: int) (t2: int) (cred: credential) (r: session_record)
  : Lemma
    (requires t1 >= r.sr_expires_at /\ t2 >= t1)
    (ensures is_refused (decide t2 cred (OSome r)) == true) =
  ()

let expired_after_use_still_refused (t1: int) (t_use: int) (t2: int) (cred: credential) (r: session_record)
  : Lemma
    (requires decide t1 cred (OSome r) == DRefused RExpired /\ t2 >= t1)
    (ensures decide t2 cred (OSome (record_use t_use r)) == DRefused RExpired) =
  ()

let identity_expiry_monotone (t1: int) (t_use: int) (t2: int) (cred: credential) (r: session_record)
  : Lemma
    (requires t2 >= t1)
    (ensures
      (record_use t_use r).sr_expires_at == r.sr_expires_at /\
      (decide t1 cred (OSome r) == DRefused RExpired ==>
        decide t2 cred (OSome r) == DRefused RExpired /\
        decide t2 cred (OSome (record_use t_use r)) == DRefused RExpired) /\
      (t1 >= r.sr_expires_at ==>
        is_refused (decide t2 cred (OSome r)) == true /\
        is_refused (decide t2 cred (OSome (record_use t_use r))) == true)) =
  ()

(* ───────────────────────────────────────────────────────────────────
   Theorem 4: `identity-forms-disjoint`
   Subject formatting is injective, anonymous formatting is injective,
   subject and anonymous forms are strictly disjoint and non-empty,
   and both round-trip through their parsers.
   ─────────────────────────────────────────────────────────────────── *)

let rec len_nonneg (#a: Type0) (xs: list a)
  : Lemma (ensures len xs >= 0) (decreases xs) =
  match xs with
  | [] -> ()
  | _ :: rest -> len_nonneg rest

let rec len_append (#a: Type0) (xs: list a) (ys: list a)
  : Lemma (ensures len (append xs ys) == len xs + len ys) (decreases xs) =
  match xs with
  | [] -> ()
  | _ :: rest -> len_append rest ys

let rec take_drop_append (#a: Type0) (xs: list a) (ys: list a)
  : Lemma
    (ensures take (len xs) (append xs ys) == xs /\ drop (len xs) (append xs ys) == ys)
    (decreases xs) =
  match xs with
  | [] -> ()
  | _ :: rest ->
    len_nonneg rest;
    take_drop_append rest ys

let append_injective_eq_len (#a: Type0) (xs1: list a) (ys1: list a) (xs2: list a) (ys2: list a)
  : Lemma
    (requires len xs1 == len xs2 /\ append xs1 ys1 == append xs2 ys2)
    (ensures xs1 == xs2 /\ ys1 == ys2) =
  take_drop_append xs1 ys1;
  take_drop_append xs2 ys2

let rec digits_loop_props (n: int) (acc: list int)
  : Lemma
    (requires n > 0 /\ all_digits acc == true)
    (ensures
      Cons? (digits_loop n acc) /\
      all_digits (digits_loop n acc) == true /\
      is_nonzero_digit (hd_or_neg1 (digits_loop n acc)) == true)
    (decreases n) =
  let d = 48 + (n % 10) in
  let q = n / 10 in
  if q <= 0 then ()
  else digits_loop_props q (d :: acc)

let digits_of_nat_props (n: int)
  : Lemma
    (requires n > 0)
    (ensures
      Cons? (digits_of_nat n) /\
      all_digits (digits_of_nat n) == true /\
      is_nonzero_digit (hd_or_neg1 (digits_of_nat n)) == true) =
  digits_loop_props n []

let rec digits_loop_val (n: int) (acc: list int)
  : Lemma
    (requires n > 0)
    (ensures val_loop 0 (digits_loop n acc) == val_loop n acc)
    (decreases n) =
  let d = 48 + (n % 10) in
  let q = n / 10 in
  if q <= 0 then ()
  else digits_loop_val q (d :: acc)

let digits_of_nat_val (n: int)
  : Lemma
    (requires n > 0)
    (ensures val_loop 0 (digits_of_nat n) == n) =
  digits_loop_val n []

let digits_of_nat_injective (n1: int) (n2: int)
  : Lemma
    (requires n1 > 0 /\ n2 > 0 /\ digits_of_nat n1 == digits_of_nat n2)
    (ensures n1 == n2) =
  digits_of_nat_val n1;
  digits_of_nat_val n2

let rec split_at_colon_append (ds: list int) (rest: list int)
  : Lemma
    (requires all_digits ds == true)
    (ensures split_at_colon (append ds (58 :: rest)) == OSome (Pair ds rest))
    (decreases ds) =
  match ds with
  | [] -> ()
  | _ :: tail -> split_at_colon_append tail rest

let subject_format_injective (s1: subject) (s2: subject)
  : Lemma
    (requires is_valid_subject s1 == true /\ is_valid_subject s2 == true /\ format_subject s1 == format_subject s2)
    (ensures s1 == s2) =
  let n1 = len s1.s_issuer in
  let n2 = len s2.s_issuer in
  digits_of_nat_props n1;
  digits_of_nat_props n2;
  split_at_colon_append (digits_of_nat n1) (append s1.s_issuer s1.s_id);
  split_at_colon_append (digits_of_nat n2) (append s2.s_issuer s2.s_id);
  digits_of_nat_injective n1 n2;
  append_injective_eq_len s1.s_issuer s1.s_id s2.s_issuer s2.s_id

let anonymous_format_injective (id1: session_id) (id2: session_id)
  : Lemma
    (requires format_anonymous id1 == format_anonymous id2)
    (ensures id1 == id2) =
  ()

let subject_and_anonymous_forms_disjoint (s: subject) (id: session_id)
  : Lemma (ensures format_subject s =!= format_anonymous id) =
  let n = len s.s_issuer in
  if n <= 0 then ()
  else digits_of_nat_props n

let principal_forms_non_empty (s: subject) (id: session_id) (d: decision)
  : Lemma (ensures
      Cons? (format_subject s) /\
      Cons? (format_anonymous id) /\
      (principal_string_or_empty d == [] <==> is_refused d == true)) =
  let n = len s.s_issuer in
  if n <= 0 then ()
  else digits_of_nat_props n

let subject_parse_format_roundtrip (s: subject)
  : Lemma
    (requires is_valid_subject s == true)
    (ensures try_parse_subject (format_subject s) == OSome s) =
  let n = len s.s_issuer in
  let ds = digits_of_nat n in
  let rest = append s.s_issuer s.s_id in
  digits_of_nat_props n;
  digits_of_nat_val n;
  split_at_colon_append ds rest;
  len_nonneg (Cons?.tl ds);
  len_append s.s_issuer s.s_id;
  len_append ds (58 :: rest);
  take_drop_append s.s_issuer s.s_id

let anonymous_parse_format_roundtrip (id: session_id)
  : Lemma
    (requires is_valid_session_id id == true)
    (ensures try_parse_anonymous (format_anonymous id) == OSome id) =
  ()

let principal_parse_format_roundtrip (p: principal_form)
  : Lemma
    (requires is_valid_principal p == true)
    (ensures try_parse_principal (format_principal p) == OSome p) =
  match p with
  | PSubject s ->
    digits_of_nat_props (len s.s_issuer);
    subject_parse_format_roundtrip s
  | PAnonymous id ->
    anonymous_parse_format_roundtrip id

let identity_forms_disjoint (p1: principal_form) (p2: principal_form)
  : Lemma
    (requires is_valid_principal p1 == true /\ is_valid_principal p2 == true)
    (ensures
      (format_principal p1 == format_principal p2 ==> p1 == p2) /\
      (PSubject? p1 /\ PAnonymous? p2 ==> format_principal p1 =!= format_principal p2) /\
      Cons? (format_principal p1) /\
      try_parse_principal (format_principal p1) == OSome p1) =
  principal_parse_format_roundtrip p1;
  match p1, p2 with
  | PSubject s1, PSubject s2 ->
    digits_of_nat_props (len s1.s_issuer);
    if format_subject s1 = format_subject s2 then subject_format_injective s1 s2 else ()
  | PAnonymous id1, PAnonymous id2 ->
    if format_anonymous id1 = format_anonymous id2 then anonymous_format_injective id1 id2 else ()
  | PSubject s1, PAnonymous id2 ->
    digits_of_nat_props (len s1.s_issuer);
    subject_and_anonymous_forms_disjoint s1 id2
  | PAnonymous id1, PSubject s2 ->
    subject_and_anonymous_forms_disjoint s2 id1
