#!/usr/bin/env python3
"""Offline tests for every decision the gate makes. No network: a local key plays the authorization server."""
import hashlib
import json
import time
import unittest
import uuid

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, rsa

import gate as g

ISS, RES, T0 = "https://idp.example/oauth2/aus1", "http://127.0.0.1:18091/mcp", 1_800_000_000
AS_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_AS = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def ec_key():
    k = ec.generate_private_key(ec.SECP256R1())
    jwk = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(k.public_key()))
    return k, {x: jwk[x] for x in ("kty", "crv", "x", "y")}


AGENT, AGENT_JWK = ec_key()
THIEF, THIEF_JWK = ec_key()


def token(key=AS_KEY, kid="k1", jkt="agent", **over):
    c = {"iss": ISS, "aud": RES, "cid": "agent-1", "sub": "agent-1", "scp": [g.READ], "iat": T0 - 10, "exp": T0 + 290}
    if jkt:
        c["cnf"] = {"jkt": g.thumbprint(AGENT_JWK) if jkt == "agent" else jkt}
    c.update(over)
    return jwt.encode({k: v for k, v in c.items() if v is not None}, key, algorithm="RS256", headers={"kid": kid})


def proof(tok, key=AGENT, jwk=AGENT_JWK, htm="POST", htu=RES, typ="dpop+jwt", alg="ES256", **over):
    p = {"htm": htm, "htu": htu, "iat": T0, "jti": uuid.uuid4().hex, "ath": g.b64u(hashlib.sha256(tok.encode()).digest())}
    p.update(over)
    return jwt.encode({k: v for k, v in p.items() if v is not None}, key, algorithm=alg, headers={"typ": typ, "jwk": jwk})


def gate(**kw):
    keys = {"k1": AS_KEY.public_key()}
    gt = g.Gate(ISS, RES, keys.get, clock=lambda: T0, **kw)
    gt.born = T0 - 3600
    return gt


def why(fn):
    try:
        fn()
    except g.Denied as d:
        return d.reason
    return "ALLOWED"


def ask(gt, tok, prf="auto", scheme="DPoP", method="POST"):
    proofs = [proof(tok)] if prf == "auto" else ([prf] if prf else [])
    return why(lambda: gt.check(method, RES, f"{scheme} {tok}" if tok else "", proofs))


class Allowed(unittest.TestCase):
    def test_a_bound_token_with_its_proof_gets_in(self):
        t = token()
        claims, client, tok = gate().check("POST", RES, "DPoP " + t, [proof(t)])
        self.assertEqual((client, tok, g.scopes_of(claims)), ("agent-1", t, [g.READ]))

    def test_scopes_as_a_string_or_a_list(self):
        self.assertEqual(g.scopes_of({"scp": ["a", "b"]}), ["a", "b"])
        self.assertEqual(g.scopes_of({"scope": "a b"}), ["a", "b"])
        self.assertEqual(g.scopes_of({}), [])

    def test_audience_may_be_one_of_several(self):
        self.assertEqual(ask(gate(), token(aud=["api://other", RES])), "ALLOWED")

    def test_htu_ignores_query_and_trailing_slash_but_not_host_or_path(self):
        t = token()
        self.assertEqual(ask(gate(), t, proof(t, htu=RES + "/?x=1#f")), "ALLOWED")
        self.assertEqual(ask(gate(), t, proof(t, htu="http://127.0.0.1:18092/mcp")), "proof-wrong-request")
        self.assertEqual(ask(gate(), t, proof(t, htu="http://other.example:18091/mcp")), "proof-wrong-request")
        self.assertEqual(ask(gate(), t, proof(t, htu="http://127.0.0.1:18091/other")), "proof-wrong-request")
        self.assertEqual(ask(gate(), t, proof(t, htu="https://127.0.0.1:18091/mcp")), "proof-wrong-request")


class TheToken(unittest.TestCase):
    def test_nothing_sent(self):
        self.assertEqual(ask(gate(), ""), "no-token")
        self.assertEqual(why(lambda: gate().check("POST", RES, "DPoP ", [])), "no-token")

    def test_not_a_jwt(self):
        self.assertEqual(ask(gate(), "abc.def"), "malformed-token")

    def test_signed_by_somebody_else_claiming_to_be_our_issuer(self):
        self.assertEqual(ask(gate(), token(key=OTHER_AS)), "bad-signature")

    def test_unknown_key_id(self):
        self.assertEqual(ask(gate(), token(kid="nope")), "bad-signature")

    def test_unsigned_token_is_not_accepted(self):
        t = jwt.encode({"iss": ISS, "aud": RES, "exp": T0 + 100, "cnf": {"jkt": g.thumbprint(AGENT_JWK)}}, None, algorithm="none",
                       headers={"kid": "k1"})
        self.assertEqual(ask(gate(), t), "bad-signature")

    def test_hmac_with_the_public_key_is_not_accepted(self):
        import base64
        t = token()
        head = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "kid": "k1", "typ": "JWT"}).encode()).rstrip(b"=").decode()
        forged = head + "." + t.split(".")[1] + "." + "AAAA"
        self.assertEqual(ask(gate(), forged), "bad-signature")

    def test_a_token_from_another_issuer(self):
        self.assertEqual(ask(gate(), token(key=OTHER_AS, iss="https://idp.example/oauth2/aus2")), "wrong-issuer")

    def test_a_valid_token_issued_for_another_resource(self):
        # the confused deputy: same issuer, same key, honest client, but minted for a different server
        self.assertEqual(ask(gate(), token(aud="http://127.0.0.1:18092/mcp")), "wrong-audience")
        self.assertEqual(ask(gate(), token(aud=None)), "wrong-audience")

    def test_and_that_is_exactly_what_gets_in_when_nobody_checks_the_audience(self):
        self.assertEqual(ask(gate(check_audience=False), token(aud="http://127.0.0.1:18092/mcp")), "ALLOWED")

    def test_expired(self):
        self.assertEqual(ask(gate(), token(exp=T0)), "expired")
        self.assertEqual(ask(gate(), token(exp=T0 + 1)), "ALLOWED")
        self.assertEqual(ask(gate(), token(exp=None)), "expired")

    def test_a_token_bound_to_no_key_is_refused(self):
        self.assertEqual(ask(gate(), token(jkt=None)), "token-not-bound")
        self.assertEqual(ask(gate(), token(jkt=None), scheme="Bearer", prf=None), "token-not-bound")


class TheProof(unittest.TestCase):
    def test_a_stolen_token_sent_as_plain_bearer(self):
        self.assertEqual(ask(gate(), token(), prf=None, scheme="Bearer"), "bound-token-sent-as-bearer")
        t = token()
        self.assertEqual(ask(gate(), t, scheme="Bearer"), "bound-token-sent-as-bearer")

    def test_a_stolen_token_with_no_proof(self):
        self.assertEqual(ask(gate(), token(), prf=None), "no-proof")

    def test_a_stolen_token_with_a_proof_from_the_thiefs_own_key(self):
        t = token()
        self.assertEqual(ask(gate(), t, proof(t, key=THIEF, jwk=THIEF_JWK)), "proof-wrong-key")

    def test_a_proof_claiming_the_agents_key_but_signed_by_another(self):
        t = token()
        self.assertEqual(ask(gate(), t, proof(t, key=THIEF, jwk=AGENT_JWK)), "proof-invalid")

    def test_a_captured_proof_used_twice(self):
        gt, t = gate(), token()
        p = proof(t)
        self.assertEqual(ask(gt, t, p), "ALLOWED")
        self.assertEqual(ask(gt, t, p), "proof-replayed")
        self.assertEqual(ask(gt, t), "ALLOWED")                # a fresh proof is fine

    def test_a_captured_proof_used_for_another_method(self):
        t = token()
        self.assertEqual(ask(gate(), t, proof(t, htm="GET")), "proof-wrong-request")
        self.assertEqual(ask(gate(), t, proof(t), method="DELETE"), "proof-wrong-request")

    def test_a_captured_proof_used_with_another_token(self):
        t1, t2 = token(), token(scp=[g.READ, g.DISABLE])
        self.assertEqual(ask(gate(), t2, proof(t1)), "proof-wrong-token")
        self.assertEqual(ask(gate(), t1, proof(t1, ath=None)), "proof-wrong-token")

    def test_an_old_proof_or_one_from_the_future(self):
        t = token()
        self.assertEqual(ask(gate(), t, proof(t, iat=T0 - 61)), "proof-stale")
        self.assertEqual(ask(gate(), t, proof(t, iat=T0 + 61)), "proof-stale")
        self.assertEqual(ask(gate(), t, proof(t, iat=T0 - 59)), "ALLOWED")
        self.assertEqual(ask(gate(), t, proof(t, iat=None)), "proof-stale")

    def test_malformed_proofs(self):
        t = token()
        self.assertEqual(ask(gate(), t, proof(t, typ="JWT")), "proof-invalid")
        self.assertEqual(ask(gate(), t, proof(t, jti=None)), "proof-invalid")
        self.assertEqual(ask(gate(), t, proof(t, jti="short")), "proof-invalid")
        self.assertEqual(ask(gate(), t, "not-a-jwt"), "proof-invalid")
        self.assertEqual(why(lambda: gate().check("POST", RES, "DPoP " + t, [proof(t), proof(t)])), "proof-invalid")

    def test_a_proof_carrying_a_private_or_symmetric_key_is_refused(self):
        t = token()
        priv = dict(AGENT_JWK, d="AAAA")
        self.assertEqual(ask(gate(), t, proof(t, jwk=priv)), "proof-invalid")
        sym = jwt.encode({"htm": "POST", "htu": RES, "iat": T0, "jti": "x" * 16}, "s" * 32, algorithm="HS256",
                         headers={"typ": "dpop+jwt", "jwk": {"kty": "oct", "k": g.b64u(b"s" * 32)}})
        self.assertEqual(ask(gate(), t, sym), "proof-invalid")

    def test_the_replay_memory_forgets_only_what_can_no_longer_be_replayed(self):
        now = [T0]
        gt = g.Gate(ISS, RES, {"k1": AS_KEY.public_key()}.get, clock=lambda: now[0])
        t = token(exp=T0 + 10_000)
        p = proof(t)
        self.assertEqual(ask(gt, t, p), "ALLOWED")
        now[0] = T0 + 59
        self.assertEqual(ask(gt, t, p), "proof-replayed")
        now[0] = T0 + 200
        self.assertEqual(ask(gt, t, p), "proof-stale")          # forgotten, and too old to matter
        self.assertEqual(ask(gt, t, proof(t, iat=T0 + 200)), "ALLOWED")
        self.assertEqual(len(gt.seen), 1)                       # the old one is gone, only the new one is kept

    def test_a_proof_made_before_the_server_started_is_not_believed(self):
        # a restart empties the replay memory; without this, a proof captured just before it could be used again
        now = [T0 + 30]
        gt = g.Gate(ISS, RES, {"k1": AS_KEY.public_key()}.get, clock=lambda: now[0])
        t = token()
        self.assertEqual(ask(gt, t, proof(t, iat=T0 + 29)), "proof-stale")
        self.assertEqual(ask(gt, t, proof(t, iat=T0 + 30)), "ALLOWED")

    def test_a_full_replay_memory_refuses_instead_of_forgetting(self):
        gt, t = gate(), token()
        gt.seen_max = 3
        self.assertEqual([ask(gt, t) for _ in range(4)], ["ALLOWED"] * 3 + ["proof-cache-full"])


class Thumbprint(unittest.TestCase):
    def test_rfc7638_example(self):
        jwk = {"kty": "RSA", "e": "AQAB", "alg": "RS256", "kid": "2011-04-29",
               "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}
        self.assertEqual(g.thumbprint(jwk), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")

    def test_extra_members_do_not_change_it_and_junk_is_refused(self):
        self.assertEqual(g.thumbprint(dict(AGENT_JWK, kid="x", use="sig")), g.thumbprint(AGENT_JWK))
        with self.assertRaises(ValueError):
            g.thumbprint({"kty": "EC", "crv": "P-256", "x": 1})


class AuditLine(unittest.TestCase):
    def test_shape_and_that_hostile_input_cannot_add_fields(self):
        line = g.audit_line("h", "denied", "-", "10.0.0.9", "evil client=admin", "x reason=ok\nsrc=other", "r1 from=a")
        body = line.split("nhilab: ")[1]
        self.assertEqual(body.count(" "), 4)
        self.assertEqual(body.count("src="), 1)
        self.assertIn("from=client=evil_client_admin;reason=x_reason_ok_src_other;rid=r1_from_a", body)


if __name__ == "__main__":
    unittest.main()
