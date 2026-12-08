# mcp-gate-lab

An [MCP](https://modelcontextprotocol.io/) server whose callers are workloads, not people,
and whose front door is a cloud identity provider.

Most MCP servers I see are protected by a long-lived API key in a config file, or by an
OAuth bearer token that works for whoever holds it. Agents leak tokens: into logs, into
traces, into prompts, into each other. So the question this lab asks is: **what does an
MCP server look like if a stolen token is worth nothing, and how would I know somebody
tried?**

The answer here:

- every agent is its own service identity in the identity provider (Okta, a developer tenant),
  authenticating with a signed assertion. No shared secrets anywhere.
- access tokens live five minutes, are issued for this one server (audience), carry one
  scope per kind of tool, and are **bound to a key the agent holds** ([DPoP, RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)).
  The identity provider refuses to issue an unbound one.
- the server checks all of that on every request, and each tool checks its scope.
- behind the tools sit two more narrow credentials, so that the server itself is not the
  prize: a database role that reads four columns, and an admin account that can do one thing.
- every decision goes to Wazuh, with separate rules for "no token", "wrong scope",
  "valid token without its key", "replayed proof" and "token issued for somebody else".
- a check script really sends each of those requests and waits for the alert.

It is the fourth build in a series and uses the third,
[mfa-push-fatigue-lab](https://github.com/chapter87/mfa-push-fatigue-lab), as its subject:
the tools look up how much MFA push pressure a person is under, and disable a push token.
Single node, rootless Podman, one idempotent bring-up script, 22 acceptance gates.

## Shape

```
  agent "reader"      agent "responder"            identity provider (cloud)
   own key pair        own key pair         ┌─ authorization server, audience = this MCP server
        │                   │               │   scopes: mfa.pressure.read  mfa.token.disable
        └── signed assertion + proof ──────▶│   policy: reader → read;  responder → read + disable
        ◀── 5-minute token, bound to the ───┘   tokens: 5 min, key-bound only
            agent's proof key (cnf.jkt)

  agent ── Authorization: DPoP <token> + DPoP: <fresh proof> ──▶ gate.py
                                                                  │ DPoPLayer: signature, issuer, audience, expiry,
                                                                  │            key binding, proof (method, URL, token,
                                                                  │            age, never seen before)
                                                                  │ MCP SDK:   protocol, bearer plumbing, tools
                                                                  │ tool:      scope
                         ┌────────────────────────────────────────┤
                         ▼                                        ▼
        DB role: 4 columns of the MFA log, read-only    MFA admin: may disable a token, nothing else
                                                                  │
                             every decision ── syslog/UDP ──▶ Wazuh rules 100780 … 100789
```

## Why a layer in front of the SDK

The official Python SDK (2.3.0 here) does OAuth bearer tokens: its authentication backend
accepts `Authorization: Bearer` and hands your verifier a string. That is all a verifier
gets, so it cannot check a proof of possession. `sdk_alone.py` measures what that means,
offline, with a local key playing the identity provider and three servers offering the
same tool:

```
SDK_ALONE_MEASURED sdk_default_other_audience=ran sdk_resource_check_other_audience=refused
                   sdk_resource_check_stolen_bound_token=ran with_gate_stolen_bound_token=refused with_gate_owner=ran
```

- **A.** SDK plus a verifier that checks signature, issuer and expiry, with
  `AuthSettings.validate_token_resource` left at its default: a valid token that was issued
  for *another* resource runs the tool. Checking the audience is the verifier's job unless
  you switch that setting on. Easy to miss.
- **B.** The same with `validate_token_resource=True`: the foreign token is refused. A
  key-bound token for this server, sent as a plain Bearer by somebody who does not have
  the key, still runs the tool. Nothing looks at the binding.
- **C.** B behind `gate.DPoPLayer`: both refused, the owner gets in.

None of this is a bug in the SDK. It does what it says. It means that "the token has a
`cnf` claim" protects nothing until something checks it.

`DPoPLayer` is an ASGI wrapper. It makes every decision itself (`gate.Gate.check`, which
has no network or framework in it and is what the tests exercise), then hands the request
to the SDK as an ordinary bearer request together with a voucher in a context variable.
The SDK-side verifier (`Vouched`) accepts exactly the token that was vouched for on this
request and nothing else.

## What is refused, and what the SIEM says

| request | answer | reason logged | rule | level | proven by |
|---------|--------|---------------|------|-------|-----------|
| a tool call that is allowed | 200 | `ok` | 100781 | 3 | `chk.sh sdk-client`, `wz-chain` |
| the write tool, used | 200 | `disabled=1` | 100782 | 8 | `wz-chain` |
| no token | 401 | `no-token` | 100783 | 5 | `wz-no-token` |
| a real agent calling a tool its scope does not cover | tool error | `needs=<scope>` | 100784 | 10 | `wz-scope` |
| a valid token as plain Bearer, or with no proof, or with a proof from another key | 401 | `bound-token-sent-as-bearer`, `no-proof`, `proof-wrong-key` | 100785 | 12 | `wz-stolen` |
| a captured proof sent twice, made for another server, or old | 401 | `proof-replayed`, `proof-wrong-request`, `proof-wrong-token`, `proof-stale` | 100786 | 12 | `wz-replay`, `restart` |
| a valid token the same tenant issued for another resource | 401 | `wrong-issuer`, `wrong-audience` | 100787 | 10 | `wz-other` |
| forged, unsigned, edited, expired or unbound tokens | 401 | `bad-signature`, `expired`, `token-not-bound`, … | 100788 | 8 | `wz-forged`, `wz-expired` |
| eight no-token or junk-token refusals from one address in a minute | | | 100789 | 10 | `wz-probe` |

Alerts 100784 to 100787 name the client the token belongs to. For 100785 that is the
victim: the agent whose token somebody else is holding.

On "another resource": in Okta an authorization server has one audience and its own
issuer, so a token for a different resource from the same tenant differs in both, and the
issuer check fires first. The pure audience case (same issuer, same key, other audience)
is covered by the offline tests and by `sdk_alone.py`.

## The chain

`chk.sh wz-chain` is the reason the tools exist:

1. six unanswered MFA pushes hit a throwaway user; the previous build raises its burst alert
2. the reader agent asks `push_pressure` for that person and gets exactly six
3. the responder agent calls `disable_push_token`
4. the next login attempt for that user sends no push
5. the SIEM holds one line for the read and one for the write, each naming its agent

```
WZ_CHAIN_OK pressure=100763 reader_saw_pushes=6 audit_read=100781 responder_disabled=1 audit_write=100782
            push_after_response=not_sent alerts_name_each_agent=yes
```

## What the server itself can reach

`chk.sh isolation` checks all of this against the running system:

- **Container**: read-only root, no capabilities, not root, one mount (the code,
  read-only), published on loopback only. Everything readable inside it is dumped and
  searched for seven secrets that live on the same workstation (the identity provider's
  admin token, both agents' keys, the MFA server's admin and database-owner passwords, …).
- **Database**: `SELECT` on four columns of the MFA log (user name, event type, endpoint,
  time). Not the source address, not the token table, no writes.
- **MFA admin**: privacyIDEA gives every admin every right until the first admin policy
  exists. `pi_setup.py` writes two together: the existing administrator keeps all 143
  rights by name, the new `mcp-responder` account gets `disable`. Ten other actions are
  tried with it against a real token and refused; it cannot even list tokens.

So a full compromise of the MCP server yields: counts of MFA events per user, and the
ability to disable (not enable, delete or enrol) push tokens. Annoying, loud, recoverable.

## Limits

- **A proof can be replayed for up to a minute against a second instance.** The replay
  memory is per process. One instance, as here, is fine; several need a shared store.
  A restart empties the memory, so proofs made before the server started are refused.
- **The server's own clock is trusted** for expiry and proof age.
- **No server-issued nonce.** RFC 9449 lets a server demand one, which would shrink the
  replay window from a minute to nothing. Not implemented.
- **Key binding protects the token, not the agent.** Whoever can run code as the agent
  can ask it to sign. That is a host problem; hardware-held keys are the usual answer.
- **The scope check is in each tool.** A tool added without calling `caller()` has no
  scope check. The SDK's `required_scopes` is server-wide, not per tool.
- **Per-request, stateless transport** (`stateless_http=True`, JSON responses). Server-sent
  streams and sessions are not exercised.
- **The audit feed is UDP syslog in clear text.** Fine on a lab segment.
- **Client credentials only.** There is no human in this flow: no consent screen, no
  authorization code, no dynamic client registration.

## Run it

Needs: rootless Podman, Python 3.11+ with `pyjwt[crypto]`, a privacyIDEA 3.x with its
PostgreSQL in containers, an Okta tenant with API Access Management (the free developer
tenants have it), a Wazuh manager you can run commands on.

```
cp .env.example .env && chmod 600 .env        # then edit
./up.sh                                       # identity provider (once), DB role, MFA admin, server
./wazuh/deploy.sh                             # rules onto the manager (decoder: wazuh/nhilab_decoder.xml)
./chk.sh                                      # lists the checks
./chk.sh wz-stolen                            # run one
```

`gatechk.py` borrows the software phone and the SIEM helpers from the previous build and
expects it in `../push-fatigue`. The offline parts need nothing but Python:

```
python3 -m unittest test_gate                 # 31 tests of the gate's decisions
python3 mutate.py                             # plants 33 bugs, one at a time; each must fail a test
```

## Files

| file | what |
|------|------|
| `gate.py` | the server: `Gate` (decisions), `DPoPLayer` (ASGI), `Vouched` (SDK verifier), three tools, audit |
| `agent.py` | a client: signed assertion, key-bound token, fresh proof per request |
| `sdk_client.py` | the same through the SDK's own client |
| `sdk_alone.py` | the measurement in "Why a layer in front of the SDK" |
| `okta_setup.py` | authorization servers, scopes, service apps, policies |
| `pi_setup.py` | the one-right MFA admin |
| `gatechk.py`, `chk.sh` | the checks |
| `wazuh/` | rules, decoder, deploy script |
| `GATES.md` | the acceptance ledger as it was run |

## Scope

Everything here was run against my own lab and my own developer tenant. Do the same.

MIT licence.
