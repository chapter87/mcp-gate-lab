#!/usr/bin/env python3
"""What the MCP SDK's bearer authentication does on its own, measured. Offline: a local key plays the identity provider.

Three servers, same tool, same tokens:
  A  SDK + a verifier that checks signature, issuer and expiry (what most examples do),
     AuthSettings.validate_token_resource left at its default
  B  the same with validate_token_resource=True
  C  B behind this lab's key-binding layer (gate.DPoPLayer)

Two requests an attacker would send:
  1  a valid token that the identity provider issued for ANOTHER resource
  2  a valid, key-bound token for this resource, sent as a plain Bearer by somebody without the key
"""
import json
import socket
import threading
import time
import urllib.error
import urllib.request
import warnings

import jwt
import uvicorn
from cryptography.hazmat.primitives.asymmetric import rsa

import gate as g
from agent import ProofKey, b64u

warnings.simplefilter("ignore")
ISS = "https://idp.example/oauth2/aus1"
AS = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KEYS = {"k1": AS.public_key()}


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
    return p


def mint(aud, jkt):
    now = int(time.time())
    return jwt.encode({"iss": ISS, "aud": aud, "cid": "agent-1", "sub": "agent-1", "scp": ["mfa.pressure.read"],
                       "iat": now, "exp": now + 300, "cnf": {"jkt": jkt}}, AS, algorithm="RS256", headers={"kid": "k1"})


class SignatureIssuerExpiry:
    async def verify_token(self, token):
        from mcp.server.auth.provider import AccessToken
        try:
            c = jwt.decode(token, AS.public_key(), algorithms=["RS256"], issuer=ISS, options={"verify_aud": False})
        except jwt.PyJWTError:
            return None
        return AccessToken(token=token, client_id=c["cid"], scopes=c["scp"], expires_at=c["exp"], resource=c["aud"])


def serve(kind, port):
    from mcp.server.auth.settings import AuthSettings
    from mcp.server.mcpserver import MCPServer
    from mcp.server.transport_security import TransportSecuritySettings
    res = f"http://127.0.0.1:{port}/mcp"
    extra = {} if kind == "A" else {"validate_token_resource": True}
    verifier = g.Vouched(res) if kind == "C" else SignatureIssuerExpiry()
    mcp = MCPServer("t", token_verifier=verifier,
                    auth=AuthSettings(issuer_url=ISS, resource_server_url=res, required_scopes=[], **extra))

    @mcp.tool()
    def secret() -> str:
        return "the tool ran"
    app = mcp.streamable_http_app(json_response=True, stateless_http=True,
                                  transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))
    if kind == "C":
        app = g.DPoPLayer(app, g.Gate(ISS, res, KEYS.get), lambda *a: None, "/mcp", res)
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="critical"))
    threading.Thread(target=srv.run, daemon=True).start()
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return res
        except OSError:
            time.sleep(0.05)
    raise SystemExit("server did not start")


def call(url, headers):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "secret", "arguments": {}}}).encode()
    h = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-06-18"}
    h.update(headers)
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=body, headers=h), timeout=10) as r:
            return "ran" if b"the tool ran" in r.read() else "no"
    except urllib.error.HTTPError as e:
        return f"refused({e.code})"


def main():
    owner = ProofKey()
    jkt = g.thumbprint(owner.jwk)
    out = {}
    for kind in "ABC":
        res = serve(kind, free_port())
        other = mint("http://127.0.0.1:1/another-service", jkt)
        mine = mint(res, jkt)
        out[kind] = {
            "token_for_another_resource": call(res, {"Authorization": "Bearer " + other}),
            "bound_token_as_bearer_without_key": call(res, {"Authorization": "Bearer " + mine}),
            "owner_with_proof": call(res, {"Authorization": "DPoP " + mine, "DPoP": owner.proof("POST", res, mine)}),
            "owner_as_bearer": call(res, {"Authorization": "Bearer " + mine}),
        }
    a, b, c = out["A"], out["B"], out["C"]
    print(json.dumps(out, indent=1))
    ok = (a["token_for_another_resource"] == "ran" and b["token_for_another_resource"].startswith("refused")
          and b["bound_token_as_bearer_without_key"] == "ran" and c["bound_token_as_bearer_without_key"].startswith("refused")
          and c["token_for_another_resource"].startswith("refused") and c["owner_with_proof"] == "ran")
    print(f"SDK_ALONE_MEASURED sdk_default_other_audience={a['token_for_another_resource']} "
          f"sdk_resource_check_other_audience={b['token_for_another_resource'][:7]} "
          f"sdk_resource_check_stolen_bound_token={b['bound_token_as_bearer_without_key']} "
          f"with_gate_stolen_bound_token={c['bound_token_as_bearer_without_key'][:7]} with_gate_owner={c['owner_with_proof']}"
          if ok else "SDK_ALONE_FAIL " + json.dumps(out))


if __name__ == "__main__":
    main()
