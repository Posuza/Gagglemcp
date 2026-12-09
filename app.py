import os
import re
import hmac
import subprocess
import tempfile
from pathlib import Path
from mcp.server.fastmcp import FastMCP
from starlette.responses import JSONResponse

mcp = FastMCP("Kaggle Motion Studio", stateless_http=True, json_response=True, host="0.0.0.0", port=int(os.environ.get("PORT","10000")))

def run(args, cwd=None):
    p = subprocess.run(["kaggle", *args], cwd=cwd, capture_output=True, text=True, timeout=90)
    return {"ok": p.returncode == 0, "output": (p.stdout + p.stderr)[-16000:]}

def slug(value):
    if not re.fullmatch(r"[A-Za-z0-9_-]+/[A-Za-z0-9_-]+", value):
        raise ValueError("Expected owner/slug")
    return value

@mcp.tool()
def list_notebooks() -> dict:
    """List notebooks belonging to the authenticated Kaggle account."""
    return run(["kernels","list","--mine"])

@mcp.tool()
def notebook_status(notebook: str) -> dict:
    """Check execution status of a Kaggle notebook."""
    return run(["kernels","status",slug(notebook)])

@mcp.tool()
def list_datasets() -> dict:
    """List datasets owned by the authenticated account."""
    return run(["datasets","list","--mine"])

@mcp.tool()
def submit_notebook(notebook: str, python_source: str, title: str, gpu: bool = False) -> dict:
    """Submit a Python script notebook for execution, optionally requesting GPU."""
    import json
    if len(python_source) > 200000:
        raise ValueError("Source too large")
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp)
        (p/"main.py").write_text(python_source)
        (p/"kernel-metadata.json").write_text(json.dumps({"id":slug(notebook),"title":title,"code_file":"main.py","language":"python","kernel_type":"script","is_private":True,"enable_gpu":gpu,"enable_internet":True,"dataset_sources":[],"competition_sources":[],"kernel_sources":[]}))
        return run(["kernels","push","-p",tmp])

inner = mcp.streamable_http_app()

class Auth:
    def __init__(self, app): self.app = app
    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            if scope["path"] == "/health":
                return await JSONResponse({"status":"ok"})(scope,receive,send)
            expected = os.environ.get("MCP_ACCESS_TOKEN","")
            headers = dict(scope["headers"])
            supplied = headers.get(b"authorization",b"").decode(errors="replace")
            if not expected or not hmac.compare_digest(supplied,"Bearer "+expected):
                return await JSONResponse({"error":"Unauthorized"},status_code=401)(scope,receive,send)
        await self.app(scope,receive,send)

app = Auth(inner)
