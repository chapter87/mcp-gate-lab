# MCP server (official Python SDK) with its dependencies pinned at build time.
FROM docker.io/library/python:3.12-alpine
ARG MCP_VERSION
RUN pip install --no-cache-dir "mcp==${MCP_VERSION}" "pyjwt[crypto]==2.10.1" "pg8000==1.31.2" && adduser -D -u 10001 mcp
USER mcp
WORKDIR /app
CMD ["python", "/app/gate.py"]
