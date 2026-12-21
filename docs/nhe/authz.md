# NHE Backchannel Authorization in shi-agent

Implements draft-ruvalcaba-nhe-authz-00 (11 August 2026), "NHE Backchannel Authorization: Graduated
Autonomy and Intent-Scoped Credentials for Autonomous Agent Actions". Code: `shi_agent/nhe/authz.py`.
Tests: `tests/test_nhe_authz.py`. Section numbers below are the draft's.

## 1. What is implemented, section by section

**Section 2 (relationship to the architecture).** The module is the action-time side of the
Bounded-Authority invariant of draft-ruvalcaba-nhe-arch-00 Section 2 and the Governance and Authority
component of its Section 4.6. The acting entity and the approver are named by identity strings
(`Action.actor`, `Approver.identity`); the runtime emits every step to a log sink, which is where the
audit chain of draft-ruvalcaba-nhe-audit-00 plugs in.

**Section 4 (graduated autonomy).** `SensitivityPolicy` maps each (resource, operation) to a
sensitivity, and each sensitivity to one of the three modes `autonomous`, `supervised` and `denied`.
The mode names are the draft's; a test extracts them from the Section 4 text. `SecurityRuntime.intercept`
runs the flow each mode triggers: autonomous gets a credential directly, supervised goes through the
backchannel, denied is refused. An action no rule covers cannot be assessed and is denied, never given a
default.

**Section 5 (backchannel approval flow).** `Backchannel.begin` creates the request with a random
authentication request identifier (`auth_req_id`, 128 bits), builds the binding message, mints the action
token, and routes the request over every eligible channel. `Backchannel.complete` verifies the response:
it must carry the identifier of the request being completed, carry a valid action token for that request,
be authenticated as the configured approver, arrive before expiry, and say "grant". Anything else raises
`Refused`, and the runtime turns that into a logged denial.

- Binding message (`binding_message`): actor, operation, target, the parameters in full as RFC 8785
  canonical JSON, the parameter digest with its function name, the sensitivity, the request identifier
  and the expiry.
- Action token (`ActionTokens`): HMAC-SHA-256 over a canonical payload binding the request identifier,
  the parameter digest, an expiry and a nonce. It is single-use through the durable consumption store,
  so a token for request A cannot approve request B, cannot be altered, and cannot be replayed.
- Critical actions are routed only over channels that declare `authenticated_delivery`, and a critical
  action with no such channel, or with no confirmed delivery on one, is denied (Section 5 and Section 9).
- Delivery failure on every channel, approver timeout (the approver returns None), expiry, denial, and
  any error are denials (Section 5, Section 9).

**Section 6 (intent-scoped credential).** `CredentialIssuer.issue` produces a compact JWS (a JWT, RFC
7519) signed with EdDSA over Ed25519 (RFC 8037). Header: `alg` "EdDSA", `typ` "nhe-ic+jwt", `kid`. Claims:

| claim | meaning |
|---|---|
| `iss` | the runtime that issued it |
| `aud` | the target resource identifier |
| `act` | `{"sub": <actor>}`, the acting entity (RFC 8693 actor claim) |
| `op` | the operation type |
| `pdg` | digest of the RFC 8785 canonical parameters, lowercase hexadecimal |
| `pdg_alg` | the named digest function, `sha-256` (default) or `sha3-256` |
| `mode` | `autonomous` or `supervised` |
| `iat`, `exp` | issuance and expiry, NumericDate seconds |
| `jti` | single-use identifier, 128 random bits |
| `rid`, `apr` | supervised only: the authentication request identifier and the approver |

The payload is the RFC 8785 form of the claims, so the signed bytes are deterministic. Digest linkage is
checked at issuance, not assumed: for a supervised action the issuer recomputes the digest from the
action being authorized, and refuses unless the approved prompt's action equals it, the prompt's digest
equals it, and the binding message shown to the approver contains exactly that digest line. One function,
`parameter_digest`, computes the digest at all three points (binding message, issuance, enforcement), as
Section 9 requires.

**Section 7 (enforcement).** `EnforcementPoint.admit` verifies, before anything is forwarded:

- the header is exactly `alg`, `typ`, `kid` with the expected values, the `kid` is trusted, and the
  Ed25519 signature verifies;
- the claim set is exactly the intent-scoped set for its mode;
- every bound claim matches the operation actually being forwarded: `iss` matches the key's issuer, `aud`
  the resource, `act.sub` the actor, `op` the operation, and `pdg` a digest recomputed from the forwarded
  parameters with the named function;
- lifetime from issuance: `exp - iat` must not exceed the enforcement point's own maximum, `iat` must not
  be in the future beyond the skew tolerance, and the current time must not be past `exp` or
  `iat + max_lifetime`, each plus the skew tolerance;
- then the `jti` is atomically consumed in the store; a second presentation is refused.

Both modes are supported. Resource-validated mode: a credential-aware target calls `admit` itself.
Enforcement-point mode: `forward` admits, then asks a `BackendSecretBroker` for a just-in-time,
single-operation secret, then forwards with it. If the broker fails, nothing is forwarded and the
credential stays consumed.

`ConsumptionStore` is the store interface (`consume(key, not_after) -> bool`, atomic, plus `durable`).
`SQLiteConsumptionStore` implements it on a SQLite file with a primary key, so it survives restarts and
is shared by every process on the host that opens the file. A store that does not declare itself durable
is refused at construction, because Section 9 says an in-memory list leaves an exploitable window.

**Section 9 (security considerations).** The runtime catches every exception in the flow and returns a
denial; every denial is logged with its reason; the runtime refuses to start without a log sink.

**The approver interface.** `Approver` has an `identity`, `decide(prompt)` (show the binding message to
the human, return a response or None) and `authenticate(prompt, response)`. `KeyApprover` is the
reference implementation shi-agent's DRI plugs into: its `ask` callback shows the binding message and
returns the decision with the Ed25519 key unlocked for that one answer (by the DRI passphrase today), and
the answer is a signature over the request identifier, decision, approver, and the digest the approver
saw. A FIDO2 approver later implements the same two methods with an assertion over the same statement.

## 2. Where the draft is silent or ambiguous, and the choice made

1. **Credential profile (Section 6, Section 8).** The draft says "for example a JWT" and defers the
   profile. Choice: compact JWS, EdDSA over Ed25519, `typ` "nhe-ic+jwt". Why: it is the profile the
   caller asked for, it reuses JWT as Section 8 prefers, and Ed25519 is the classical half of the NHE
   identity suite. The hybrid `ed25519+ml-dsa-65` suite from common.py was not used because JOSE has no
   registered hybrid algorithm yet; see deferred items.
2. **Claim names (Section 6, Section 10).** The draft names the bound fields but not their claims.
   Choice: `aud` for the target resource, `act.sub` for the actor (RFC 8693), and private claims `op`,
   `pdg`, `pdg_alg`, `mode`, `rid`, `apr`. An RFC 9396 `authorization_details` form would also fit;
   one form was picked so verification stays strict.
3. **The actor as a bound claim (Section 6).** Section 6 lists resource, operation and digest only. The
   actor is also bound and checked, because Section 2 names the acting entity and an operation forwarded
   for a different entity is a different action.
4. **Named digest function (Section 6).** Choice: names from the IANA Named Information Hash Algorithm
   Registry; `sha-256` default, `sha3-256` accepted; anything else refused. The digest is lowercase
   hexadecimal like the rest of the NHE suite.
5. **Parameters (Section 6).** Must be a JSON object in the restricted RFC 8785 value set of common.py
   (no floats). Why: floats are where canonicalization implementations disagree, and Section 9 requires
   identical canonicalization at three points.
6. **Sensitivity levels (Section 4, Section 5).** The draft leaves the assessment to policy but uses
   "critical" normatively in Section 5. Choice: four levels, low, moderate, high and critical; default
   modes low autonomous, the rest supervised. A policy mapping critical to autonomous is refused at
   construction, because the architecture's bounded-authority invariant says consequential actions need
   an external human grant.
7. **Unassessable actions (Section 4).** An action no rule covers is denied. Section 9's fail-closed rule
   is read as covering the classifier too.
8. **Action token form and scope (Section 5).** Choice: `nhe-at1.` + base64url(canonical payload) + `.` +
   base64url(HMAC-SHA-256), key at least 32 octets, binding request identifier, digest, expiry and nonce,
   single-use through the same durable store. The draft requires the token on link and reply channels;
   this implementation requires it on every response, which is the stricter direction and means channel
   type never has to be trusted.
9. **Approver authentication (Section 5, Section 9).** The draft protects the response with the request
   identifier and the token only, so anyone holding a link could approve. This implementation also
   requires the response to be authenticated as the configured approver (a signature by the DRI key in
   `KeyApprover`). Stricter than the draft.
10. **Authenticated delivery confirmation (Section 5).** Modeled as a channel's `authenticated_delivery`
    attribute plus `deliver()` returning True only on confirmed delivery. A channel that does not declare
    the attribute is treated as unauthenticated.
11. **Partial delivery (Section 5).** The draft says one or more channels and names all-channel failure as
    a denial; a single failed channel is not. Choice: one confirmed delivery on an eligible channel is
    enough.
12. **Lifetimes and skew (Section 7).** Default credential lifetime 60 seconds, maximum 300; default skew
    tolerance 30 seconds, maximum 120; approval request lifetime 300 seconds, maximum 3600. "Measured
    from issuance" is enforced twice: `exp - iat` must not exceed the enforcement point's own maximum,
    and the current time must not pass `iat + max_lifetime + skew`, so a credential with a generous `exp`
    still dies on the enforcement point's schedule.
13. **Synchronized time source (Section 7).** Time is an injected `Clock`. `SystemClock` reads host time
    and trusts the operator to keep the host synchronized; synchronization cannot be checked from inside
    a library, so it is stated rather than claimed.
14. **Consumption identifier (Section 7).** The store key is `jti:` + issuer + `:` + jti, so two issuers
    cannot collide. Records are kept until `exp + skew`, after which the time check refuses the credential
    anyway, so pruning cannot reopen a replay window.
15. **When consumption happens (Section 7).** After every check passes and before forwarding. A rejected
    presentation does not burn a valid credential; a broker failure after consumption does, which is the
    fail-closed direction.
16. **Binding message rendering (Section 5).** Untrusted strings are shown JSON-escaped to ASCII, so a
    bidirectional override or invisible character cannot make the approver read something other than
    what is bound. Parameters are never truncated; the message ends by stating that approval authorizes
    exactly this operation, once.
17. **Pending requests (Section 5).** Kept in process memory. A restart loses them, and a response to a
    lost request is refused, which is fail closed.

## 3. Deferred or not implemented

- **Wire encodings of the approval-flow messages** (Section 8 defers them): no CIBA endpoints, no poll,
  ping or push delivery modes. The flow is a library call; channels and approvers are interfaces.
- **Hybrid post-quantum signatures on credentials.** JOSE has no registered `ed25519+ml-dsa-65`
  algorithm; adding one would be an unregistered private profile. Deferred until the -01 profile or a
  JOSE ML-DSA registration settles it.
- **A cross-host consumption store.** SQLite is shared across processes on one host only. Replicas on
  several hosts need a backend with the same contract (a database unique key, for example); the
  `ConsumptionStore` interface is the seam.
- **Audit chain records.** The runtime emits events to a log sink; writing them into the NHE audit chain
  belongs to the audit module and is not done here.
- **Concrete channels, a real backend secret broker, and a FIDO2 approver.** Interfaces only, plus the
  `KeyApprover` reference that the DRI passphrase path uses.
- **Delegated approvers, multiple approvers, and revocation of issued credentials.** The draft does not
  specify them.
- **IANA registrations** (Section 10): none requested by -00.

## 4. Possible inconsistencies in the draft, as review input for -01

1. Section 8 says the credential's "bound-claim structure" is fixed by -00, while Section 6 offers a JWT
   only as an example and Section 10 defers the claim names. The structure cannot be both fixed and
   unnamed; -01 should name the claims.
2. Section 5 uses "Critical-sensitivity" normatively (a MUST), but Section 4 says sensitivity assessment
   is policy and defines no levels. Either define a critical level or restate the requirement in terms of
   the policy outcome.
3. Section 5 requires "authenticated delivery confirmation" for critical actions; Section 9 requires that
   "unauthenticated channels" be limited to non-critical actions. Recipient authentication and delivery
   confirmation are different properties; the two sections should name the same one.
4. Section 6 lists the bound fields as resource, operation type and parameter digest, but the abstract and
   Section 2 describe the credential as bound to the entity's specific action. The actor is not in the
   list; without it a credential minted for one entity verifies for another.
5. Section 2 says the authorization flow SHOULD be recorded in the audit chain, while Section 9 says the
   denial "is logged" as part of a MUST. Section 9 reads as requiring at least denials to be recorded;
   -01 could state which events are MUST and which SHOULD.
6. Section 5 protects responses with the request identifier and a token, and says this prevents forgery,
   but a bearer token in a link authenticates whoever holds the link, not the approver. -01 could require
   approver authentication on the response, at least for critical actions.
7. Section 7 says lifetime is "measured from issuance", while a JWT carries its own `exp`. It is not said
   whether the enforcement point applies its own maximum or trusts the issuer's `exp`; this implementation
   does both.
