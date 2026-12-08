#!/usr/bin/env python3
"""mcp-gate: an MCP server whose callers are workloads, and whose front door is a cloud IdP.

An agent that wants to use a tool here needs an access token from the authorization server
(Okta in this lab) that

  * was signed by that server,                           else  wrong-issuer / bad-signature
  * was issued for THIS resource (audience),             else  wrong-audience
  * has not expired,                                     else  expired
  * is bound to a key (RFC 9449 "cnf.jkt"),              else  token-not-bound
  * arrives with a proof signed by that key, made for this
    request, fresh, never seen before, and naming this token   (proof-*)
  * carries the scope the tool asks for.                 else  scope-denied

The MCP SDK does the protocol and the bearer plumbing. It does not do DPoP: its bearer
backend takes "Authorization: Bearer" and hands the verifier a string. So the sender
constraint lives in an ASGI layer in front of it (DPoPLayer), and the SDK's verifier only
accepts a token that layer has just vouched for. A bound token replayed as a plain Bearer
never gets a voucher.

Every decision goes to the SIEM as one line:
    src=mcpgate event=<call|denied|scope-denied|tool-error> path=<tool> remote=<address>
    from=client=<id>;reason=<why>;rid=<request tag>

Configuration (environment):
  ISSUER        the authorization server's issuer URL
  RESOURCE      this server's own URL, exactly as clients address it; also the audience
  JWKS_URL      (default: <ISSUER>/v1/keys)
  WAZUH_HOST / WAZUH_PORT / SYSLOG_HOST   where decisions are sent (UDP syslog)
  PI_DB_HOST / PI_DB_USER / PI_DB_PASSWORD   read-only view of the MFA log (tool: push_pressure)
  PI_URL / PI_RESPONDER / PI_RESPONDER_PASSWORD   an MFA admin that may disable tokens, nothing else
"""
import base64
import contextvars
import hashlib
import json
import os
import re
import socket
import threading
import time
import urllib.parse
import urllib.request
from collections import OrderedDict

import jwt

READ, DISABLE = "mfa.pressure.read", "mfa.token.disable"
PROOF_ALGS = ("ES256", "RS256", "PS256", "EdDSA")


class Denied(Exception):
    def __init__(self, reason, client="-", status=401):
        super().__init__(reason)
        self.reason, self.client, self.status = reason, client, status


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def thumbprint(jwk):
    """RFC 7638: the SHA-256 of the key's required members, in lexical order."""
    need = {"EC": ("crv", "kty", "x", "y"), "RSA": ("e", "kty", "n"), "OKP": ("crv", "kty", "x")}.get(jwk.get("kty"))
    if not need or any(not isinstance(jwk.get(k), str) for k in need):
        raise ValueError("unsupported key")
    doc = json.dumps({k: jwk[k] for k in need}, separators=(",", ":"), sort_keys=True)
    return b64u(hashlib.sha256(doc.encode()).digest())


def same_url(a, b):
    """htu comparison: scheme, host and path; query and fragment are not part of it (RFC 9449 4.3)."""
    def norm(u):
        p = urllib.parse.urlsplit(u)
        port = p.port or {"http": 80, "https": 443}.get(p.scheme)
        return (p.scheme.lower(), (p.hostname or "").lower(), port, p.path.rstrip("/") or "/")
    try:
        return norm(a) == norm(b)
    except ValueError:
        return False


class Gate:
    """All the decisions, with no network and no framework in it, so that each one can be tested."""

    def __init__(self, issuer, resource, keys, clock=time.time, proof_window=60, check_audience=True):
        self.issuer, self.resource = issuer.rstrip("/"), resource
        self.keys = keys                    # callable(kid) -> public key object, or None
        self.clock, self.window = clock, proof_window
        self.check_audience = check_audience
        self.seen = OrderedDict()           # proof jti -> when it stops mattering
        self.seen_max = 50000
        self.born = int(clock())            # the replay memory starts empty here, so nothing older is believed
        self.lock = threading.Lock()

    # -- the access token -------------------------------------------------------------------
    def token(self, raw):
        try:
            head = jwt.get_unverified_header(raw)
            loose = jwt.decode(raw, options={"verify_signature": False})
        except jwt.PyJWTError:
            raise Denied("malformed-token")
        client = str(loose.get("cid") or loose.get("client_id") or loose.get("sub") or "-")
        if str(loose.get("iss", "")).rstrip("/") != self.issuer:
            raise Denied("wrong-issuer", client)            # told apart from a forgery only for the log
        key = self.keys(head.get("kid"))
        if key is None or head.get("alg") != "RS256":
            raise Denied("bad-signature", client)
        try:
            claims = jwt.decode(raw, key, algorithms=["RS256"], options={"verify_aud": False, "verify_exp": False, "verify_iat": False, "verify_nbf": False})
        except jwt.PyJWTError:
            raise Denied("bad-signature", client)
        aud = claims.get("aud")
        if self.check_audience and self.resource not in (aud if isinstance(aud, list) else [aud]):
            raise Denied("wrong-audience", client)
        if not isinstance(claims.get("exp"), (int, float)) or claims["exp"] <= self.clock():
            raise Denied("expired", client)
        return claims, client

    # -- the proof --------------------------------------------------------------------------
    def proof(self, raw, method, url, token, jkt, client):
        try:
            head = jwt.get_unverified_header(raw)
            jwk = head.get("jwk")
            if head.get("typ") != "dpop+jwt" or head.get("alg") not in PROOF_ALGS or not isinstance(jwk, dict) \
                    or "d" in jwk or jwk.get("kty") == "oct":
                raise ValueError("header")
            mine = thumbprint(jwk)
            p = jwt.decode(raw, jwt.PyJWK(jwk).key, algorithms=[head["alg"]],
                           options={"verify_aud": False, "verify_exp": False, "verify_iat": False, "verify_nbf": False})
        except (jwt.PyJWTError, ValueError, KeyError, TypeError):
            raise Denied("proof-invalid", client)
        if mine != jkt:
            raise Denied("proof-wrong-key", client)          # a token used by somebody who does not hold its key
        if p.get("htm") != method or not isinstance(p.get("htu"), str) or not same_url(p["htu"], url):
            raise Denied("proof-wrong-request", client)
        if p.get("ath") != b64u(hashlib.sha256(token.encode()).digest()):
            raise Denied("proof-wrong-token", client)
        now = self.clock()
        if not isinstance(p.get("iat"), (int, float)) or abs(now - p["iat"]) > self.window or p["iat"] < self.born:
            raise Denied("proof-stale", client)
        jti = p.get("jti")
        if not isinstance(jti, str) or not 8 <= len(jti) <= 128:
            raise Denied("proof-invalid", client)
        with self.lock:
            while self.seen and next(iter(self.seen.values())) < now:
                self.seen.popitem(last=False)
            if jti in self.seen:
                raise Denied("proof-replayed", client)
            if len(self.seen) >= self.seen_max:              # under a flood, refuse rather than forget
                raise Denied("proof-cache-full", client, 503)
            self.seen[jti] = p["iat"] + self.window + 1

    # -- one request ------------------------------------------------------------------------
    def check(self, method, url, authorization, proofs):
        """-> (claims, client, token). `proofs` is the list of DPoP header values on the request."""
        scheme, _, token = (authorization or "").partition(" ")
        token = token.strip()
        if not token:
            raise Denied("no-token")
        claims, client = self.token(token)
        jkt = (claims.get("cnf") or {}).get("jkt") if isinstance(claims.get("cnf"), dict) else None
        if not jkt:
            raise Denied("token-not-bound", client)
        if scheme.lower() != "dpop":
            raise Denied("bound-token-sent-as-bearer", client)
        if len(proofs) != 1:
            raise Denied("no-proof" if not proofs else "proof-invalid", client)
        self.proof(proofs[0], method, url, token, jkt, client)
        return claims, client, token


def scopes_of(claims):
    s = claims.get("scp", claims.get("scope", []))
    return s.split() if isinstance(s, str) else [str(x) for x in s or []]


# ----------------------------------------------------------------------------------------------
# audit
# ----------------------------------------------------------------------------------------------
def sani(value, limit, extra=""):
    return re.sub(r"[^A-Za-z0-9_.:@\[\]/+*-" + re.escape(extra) + "]", "_", str(value or ""))[:limit] or "-"


def audit_line(host, event, tool, remote, client, reason, rid):
    stamp = time.strftime("%b %e %H:%M:%S")
    return (f"<14>{stamp} {sani(host, 48)} nhilab: src=mcpgate event={sani(event, 24)} path={sani(tool, 48)} "
            f"remote={sani(remote, 64)} from=client={sani(client, 40)};reason={sani(reason, 40)};rid={sani(rid, 24)}")


class Audit:
    def __init__(self, host, port, name):
        self.to, self.name = (host, int(port)) if host else None, name
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def __call__(self, event, tool, remote, client, reason, rid):
        line = audit_line(self.name, event, tool, remote, client, reason, rid)
        print(line[line.index("src="):], flush=True)
        if self.to:
            try:
                self.sock.sendto(line.encode(), self.to)
            except OSError as e:
                print(f"audit: not sent: {e}", flush=True)


# ----------------------------------------------------------------------------------------------
# the server
# ----------------------------------------------------------------------------------------------
VOUCHED = contextvars.ContextVar("vouched", default=None)   # what DPoPLayer established for this request


class DPoPLayer:
    """In front of the SDK's app: nothing reaches the MCP endpoint without passing Gate.check."""

    def __init__(self, app, gate, audit, path, metadata_url):
        self.app, self.gate, self.audit, self.path, self.meta = app, gate, audit, path, metadata_url

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not scope["path"].rstrip("/") == self.path:
            return await self.app(scope, receive, send)
        hdr = [(k.decode("latin1").lower(), v.decode("latin1")) for k, v in scope["headers"]]
        auth = [v for k, v in hdr if k == "authorization"]
        proofs = [v for k, v in hdr if k == "dpop"]
        rid = next((v for k, v in hdr if k == "x-request-id"), "-")
        remote = (scope.get("client") or ("-",))[0]
        try:
            if len(auth) > 1:
                raise Denied("malformed-token")
            claims, client, token = self.gate.check(scope["method"], self.gate.resource, auth[0] if auth else "", proofs)
        except Denied as d:
            self.audit("denied", "-", remote, d.client, d.reason, rid)
            kind = "invalid_dpop_proof" if d.reason.startswith("proof") or d.reason == "no-proof" else "invalid_token"
            body = json.dumps({"error": kind, "error_description": d.reason}).encode()
            await send({"type": "http.response.start", "status": d.status, "headers": [
                (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                (b"www-authenticate", f'DPoP error="{kind}", algs="{" ".join(PROOF_ALGS)}", resource_metadata="{self.meta}"'.encode())]})
            return await send({"type": "http.response.body", "body": body})
        # the SDK only speaks Bearer; hand it the token under that name, with our voucher beside it
        scope = dict(scope)
        scope["headers"] = [(k, v) for k, v in scope["headers"] if k.lower() not in (b"authorization", b"dpop")] + \
                           [(b"authorization", b"Bearer " + token.encode())]
        mark = VOUCHED.set({"token": token, "claims": claims, "client": client, "remote": remote, "rid": rid})
        try:
            await self.app(scope, receive, send)
        finally:
            VOUCHED.reset(mark)


class Vouched:
    """The SDK's token verifier: accepts exactly the token DPoPLayer vouched for on this request."""

    def __init__(self, resource):
        self.resource = resource

    async def verify_token(self, token):
        from mcp.server.auth.provider import AccessToken
        v = VOUCHED.get()
        if not v or v["token"] != token:
            return None
        c = v["claims"]
        return AccessToken(token=token, client_id=v["client"], scopes=scopes_of(c), expires_at=int(c["exp"]),
                           resource=self.resource, subject=str(c.get("sub", "")) or None)


def jwks_keys(url, ttl=600):
    """kid -> key, from the authorization server; refetched for an unknown kid, at most once a minute."""
    state = {"keys": {}, "at": 0.0, "miss": 0.0}
    lock = threading.Lock()

    def fetch():
        with urllib.request.urlopen(urllib.request.Request(url, headers={"Accept": "application/json"}), timeout=10) as r:
            doc = json.loads(r.read())
        state["keys"] = {k["kid"]: jwt.PyJWK(k).key for k in doc.get("keys", []) if k.get("kty") == "RSA" and k.get("kid")}
        state["at"] = time.time()

    def get(kid):
        with lock:
            try:
                if time.time() - state["at"] > ttl or (kid not in state["keys"] and time.time() - state["miss"] > 60):
                    state["miss"] = time.time()
                    fetch()
            except (OSError, ValueError) as e:
                print(f"jwks: {e}", flush=True)
            return state["keys"].get(kid)
    return get


def build(env=os.environ):
    from mcp.server.auth.middleware.auth_context import get_access_token
    from mcp.server.auth.settings import AuthSettings
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.server.mcpserver import MCPServer
    from mcp.server.transport_security import TransportSecuritySettings

    issuer, resource = env["ISSUER"].rstrip("/"), env["RESOURCE"]
    gate = Gate(issuer, resource, jwks_keys(env.get("JWKS_URL") or issuer + "/v1/keys"))
    audit = Audit(env.get("WAZUH_HOST"), env.get("WAZUH_PORT", "514"), env.get("SYSLOG_HOST", "mcp-gate"))
    mcp = MCPServer("mcp-gate", instructions="MFA pressure lookups and one response action, for authorized agents.",
                    token_verifier=Vouched(resource),
                    auth=AuthSettings(issuer_url=issuer, resource_server_url=resource, required_scopes=[],
                                      validate_token_resource=True))

    def caller(tool, scope):
        """Who is calling, and may they? Says so to the SIEM either way."""
        v = VOUCHED.get() or {}
        tok = get_access_token()
        client, remote, rid = (tok.client_id if tok else "-"), v.get("remote", "-"), v.get("rid", "-")
        if not tok or (scope and scope not in tok.scopes):
            audit("scope-denied", tool, remote, client, "needs=" + (scope or "token"), rid)
            raise ToolError(f"this tool needs scope {scope}")
        return lambda event="call", reason="ok": audit(event, tool, remote, client, reason, rid)

    @mcp.tool()
    def whoami() -> dict:
        """The identity this server sees for the caller."""
        say = caller("whoami", None)
        tok = get_access_token()
        say()
        return {"client": tok.client_id, "scopes": sorted(tok.scopes), "expires_in": int(tok.expires_at - time.time())}

    @mcp.tool()
    def push_pressure(person: str, hours: int = 24) -> dict:
        """How many MFA pushes this person was sent, and how they answered, in the last hours (1-168)."""
        say = caller("push_pressure", READ)
        if not re.fullmatch(r"[A-Za-z0-9._@-]{1,64}", person) or not 1 <= hours <= 168:
            say("tool-error", "bad-argument")
            raise ToolError("person: letters, digits, . _ @ - ; hours: 1-168")
        try:
            rows = _mfa_log(env, person, hours)
        except Exception as e:
            say("tool-error", type(e).__name__)
            raise ToolError("the MFA log is not reachable")
        say()
        return {"person": person, "hours": hours, **rows}

    @mcp.tool()
    def disable_push_token(serial: str, reason: str) -> dict:
        """Disable one push token (the response to an account under push pressure). It can be enabled again."""
        say = caller("disable_push_token", DISABLE)
        if not re.fullmatch(r"PIPU[0-9A-F]{4,16}", serial) or not 4 <= len(reason) <= 200:
            say("tool-error", "bad-argument")
            raise ToolError("serial: a push token serial; reason: 4-200 characters")
        try:
            n = _pi_disable(env, serial)
        except Exception as e:
            say("tool-error", type(e).__name__)
            raise ToolError("the MFA server refused or did not answer")
        say("call", "disabled=" + str(n))
        return {"serial": serial, "disabled": n}

    app = mcp.streamable_http_app(streamable_http_path="/mcp", json_response=True, stateless_http=True, host="0.0.0.0",
                                  transport_security=TransportSecuritySettings(
                                      enable_dns_rebinding_protection=True,
                                      allowed_hosts=[urllib.parse.urlsplit(resource).netloc],
                                      allowed_origins=[]))
    p = urllib.parse.urlsplit(resource)
    meta = f"{p.scheme}://{p.netloc}/.well-known/oauth-protected-resource{p.path}"
    return DPoPLayer(app, gate, audit, p.path.rstrip("/"), meta)


# ----------------------------------------------------------------------------------------------
# what the tools reach: each with its own narrow credential
# ----------------------------------------------------------------------------------------------
_SQL = ("select event_type, count(*) from authentication_log where username = %s "
        "and timestamp > (now() at time zone 'utc') - make_interval(hours => %s) "
        "and endpoint in ('/validate/check', '/ttype/push', '/validate/polltransaction') group by 1")


def _mfa_log(env, person, hours):
    import pg8000.dbapi
    con = pg8000.dbapi.connect(user=env["PI_DB_USER"], password=env["PI_DB_PASSWORD"], host=env["PI_DB_HOST"],
                               database=env.get("PI_DB_NAME", "pi"), timeout=8)
    try:
        cur = con.cursor()
        cur.execute(_SQL, (person, hours))
        return {"events": {str(k).lower(): int(n) for k, n in cur.fetchall()}}
    finally:
        con.close()


def _pi_call(url, data=None, token=None, method="POST"):
    req = urllib.request.Request(url, method=method, data=urllib.parse.urlencode(data).encode() if data else None,
                                 headers={"Authorization": token} if token else {})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())["result"]["value"]


def _pi_disable(env, serial):
    base = env["PI_URL"].rstrip("/")
    tok = _pi_call(base + "/auth", {"username": env["PI_RESPONDER"], "password": env["PI_RESPONDER_PASSWORD"]})["token"]
    return int(_pi_call(base + "/token/disable", {"serial": serial}, tok))


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(build(), host="0.0.0.0", port=int(os.environ.get("PORT", "8000")), log_level="warning", access_log=False)
