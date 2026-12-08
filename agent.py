#!/usr/bin/env python3
"""A workload that uses mcp-gate: gets a key-bound token from the authorization server, calls a tool.

    agent = Agent(issuer, client_id, private_key_pem, kid)
    agent.tool(url, "push_pressure", {"person": "alice"}, scope="mfa.pressure.read")

The client authenticates to the authorization server with a signed assertion (no shared
secret), and the token it gets is bound to a second key that is made in this process and
never written anywhere. Every request carries a fresh proof signed with that key.

`send()` exposes the pieces (scheme, proof, token) so that the lab's checks can also
send the requests an attacker would.
"""
import hashlib
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


class AuthError(Exception):
    def __init__(self, status, body):
        super().__init__(f"{status} {json.dumps(body)[:200]}")
        self.status, self.body = status, body


def b64u(raw):
    import base64
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


class ProofKey:
    """The key a token is bound to."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        j = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(self.key.public_key()))
        self.jwk = {k: j[k] for k in ("kty", "crv", "x", "y")}

    def proof(self, method, url, token=None, nonce=None, **over):
        p = {"htm": method, "htu": url.split("?")[0], "iat": int(time.time()), "jti": secrets.token_urlsafe(16)}
        if nonce:
            p["nonce"] = nonce
        if token:
            p["ath"] = b64u(hashlib.sha256(token.encode()).digest())
        p.update(over)
        return jwt.encode(p, self.key, algorithm="ES256", headers={"typ": "dpop+jwt", "jwk": self.jwk})


def _http(method, url, headers, data=None, timeout=25):
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw, status, hdrs = r.read(), r.status, r.headers
    except urllib.error.HTTPError as e:
        raw, status, hdrs = e.read(), e.code, e.headers
    try:
        body = json.loads(raw.decode() or "null")
    except ValueError:
        body = {"raw": raw[:300].decode("utf8", "replace")}
    return status, body, hdrs


class Agent:
    def __init__(self, issuer, client_id, private_key_pem, kid):
        self.issuer, self.client_id, self.kid = issuer.rstrip("/"), client_id, kid
        self._key = serialization.load_pem_private_key(private_key_pem, None)
        self.pk = ProofKey()
        self._tokens = {}

    def token(self, scope, issuer=None, fresh=False):
        issuer = (issuer or self.issuer).rstrip("/")
        have = self._tokens.get((issuer, scope))
        if have and not fresh and time.time() < have[1] - 30:
            return have[0]
        url, nonce = issuer + "/v1/token", None
        for _ in range(3):                                  # the first try is answered with a nonce to use
            now = int(time.time())
            assertion = jwt.encode({"iss": self.client_id, "sub": self.client_id, "aud": url, "iat": now, "exp": now + 120,
                                    "jti": secrets.token_urlsafe(16)}, self._key, algorithm="RS256", headers={"kid": self.kid})
            form = urllib.parse.urlencode({
                "grant_type": "client_credentials", "scope": scope,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": assertion}).encode()
            status, body, hdrs = _http("POST", url, {"Content-Type": "application/x-www-form-urlencoded",
                                                     "Accept": "application/json", "DPoP": self.pk.proof("POST", url, nonce=nonce)}, form)
            if status == 200:
                if body.get("token_type") != "DPoP":
                    raise AuthError(status, {"error": "token is not key-bound", "token_type": body.get("token_type")})
                self._tokens[(issuer, scope)] = (body["access_token"], time.time() + int(body.get("expires_in", 300)))
                return body["access_token"]
            if status == 400 and isinstance(body, dict) and body.get("error") == "use_dpop_nonce":
                nonce = hdrs.get("DPoP-Nonce")
                continue
            raise AuthError(status, body)
        raise AuthError(400, {"error": "no usable DPoP nonce after three tries"})

    def tool(self, url, name, args=None, scope="mfa.pressure.read", rid=None):
        tok = self.token(scope)
        return send(url, rpc_tool(name, args), authorization="DPoP " + tok, proof=self.pk.proof("POST", url, tok), rid=rid)


def rpc_tool(name, args=None):
    return {"jsonrpc": "2.0", "id": secrets.randbelow(10**6), "method": "tools/call", "params": {"name": name, "arguments": args or {}}}


def send(url, message, authorization=None, proof=None, rid=None, method="POST"):
    """One MCP request over streamable HTTP. -> (http status, reply, headers)"""
    h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
         "MCP-Protocol-Version": "2025-06-18"}
    if authorization:
        h["Authorization"] = authorization
    if proof:
        h["DPoP"] = proof
    if rid:
        h["X-Request-Id"] = rid
    return _http(method, url, h, json.dumps(message).encode() if message is not None else None)


def result_of(reply):
    """The tool's structured answer, or raises with the tool's error text."""
    r = (reply or {}).get("result") or {}
    if r.get("isError") or "result" not in (reply or {}):
        text = " ".join(c.get("text", "") for c in r.get("content", [])) or json.dumps(reply)[:200]
        raise RuntimeError(text)
    if r.get("structuredContent") is not None:
        return r["structuredContent"]
    return json.loads(r["content"][0]["text"])
