#!/usr/bin/env python3
"""The same door, opened by the MCP SDK's own client instead of hand-made requests.

The SDK client knows OAuth bearer tokens; the key-bound part is added here as an httpx auth
hook that signs a fresh proof for every request the client makes.

    ISSUER=... RESOURCE=... CLIENT_ID=... KID=... KEY_FILE=... python3 sdk_client.py <person>
"""
import asyncio
import json
import os
import sys

import httpx2

from mcp import ClientSession
from mcp.client.streamable_http import create_mcp_http_client, streamable_http_client

import agent


class KeyBound(httpx2.Auth):
    def __init__(self, who, scope):
        self.who, self.scope = who, scope

    def auth_flow(self, request):
        tok = self.who.token(self.scope)
        request.headers["Authorization"] = "DPoP " + tok
        request.headers["DPoP"] = self.who.pk.proof(request.method, str(request.url), tok)
        request.headers["X-Request-Id"] = os.environ.get("RID", "sdk-client")
        yield request


async def main(person):
    e = os.environ
    who = agent.Agent(e["ISSUER"], e["CLIENT_ID"], open(e["KEY_FILE"], "rb").read(), e["KID"])
    async with create_mcp_http_client(auth=KeyBound(who, "mfa.pressure.read")) as http:
        async with streamable_http_client(e["RESOURCE"], http_client=http) as streams:
            async with ClientSession(streams[0], streams[1]) as s:
                init = await s.initialize()
                tools = sorted(t.name for t in (await s.list_tools()).tools)
                r = await s.call_tool("push_pressure", {"person": person, "hours": 1})
                body = r.structured_content if getattr(r, "structured_content", None) else json.loads(r.content[0].text)
                print("SDK_CLIENT_RESULT " + json.dumps({"server": init.server_info.name, "tools": tools, "is_error": bool(r.is_error),
                                                          "answer": body}, sort_keys=True))


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
