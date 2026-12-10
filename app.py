import os
import re
import hmac
import subprocess
import tempfile
import json
import base64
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
def submit_notebook(notebook: str, python_source: str, title: str, gpu: bool = False, dataset_sources: list[str] | None = None) -> dict:
    """Submit a Python script notebook for execution, optionally requesting GPU."""
    import json
    if len(python_source) > 200000:
        raise ValueError("Source too large")
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp)
        (p/"main.py").write_text(python_source)
        (p/"kernel-metadata.json").write_text(json.dumps({"id":slug(notebook),"title":title,"code_file":"main.py","language":"python","kernel_type":"script","is_private":True,"enable_gpu":gpu,"enable_internet":True,"dataset_sources":[slug(x) for x in (dataset_sources or [])],"competition_sources":[],"kernel_sources":[]}))
        return run(["kernels","push","-p",tmp])

@mcp.tool()
def notebook_output(notebook: str) -> dict:
    """Retrieve notebook output manifest and small text files, including logs when available."""
    with tempfile.TemporaryDirectory() as tmp:
        result = run(["kernels", "output", slug(notebook), "-p", tmp])
        files = []
        for p in Path(tmp).rglob("*"):
            if p.is_file() and not p.is_symlink():
                entry = {"name": str(p.relative_to(tmp)), "bytes": p.stat().st_size}
                if p.suffix.lower() in {".txt", ".log", ".json", ".csv"} and p.stat().st_size <= 32000:
                    entry["text"] = p.read_text(errors="replace")
                files.append(entry)
                if len(files) >= 100:
                    break
        return {"result": result, "files": files}

@mcp.tool()
def dataset_files(dataset: str) -> dict:
    """List files in an accessible Kaggle dataset."""
    return run(["datasets", "files", slug(dataset)])

@mcp.tool()
def save_dataset(dataset: str, title: str, files: dict[str, str], new_version: bool = False, message: str = "Update files") -> dict:
    """Create a private dataset or publish a new version from small UTF-8 text files."""
    identifier = slug(dataset)
    if not files or len(files) > 30 or sum(len(v.encode()) for v in files.values()) > 500000:
        raise ValueError("Supply 1-30 text files totaling at most 500 KB")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name, value in files.items():
            if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,100}", name) or name == "dataset-metadata.json":
                raise ValueError("Invalid filename")
            (root / name).write_text(value, encoding="utf-8")
        (root / "dataset-metadata.json").write_text(json.dumps({"title": title, "id": identifier, "licenses": [{"name": "other"}]}))
        if new_version:
            return run(["datasets", "version", "-p", tmp, "-m", message])
        return run(["datasets", "create", "-p", tmp])

# Public MCP exposes diagnostics only; private tools retain bearer authentication.
from contextlib import AsyncExitStack
from starlette.applications import Starlette
from starlette.routing import Mount, Route

public = FastMCP("GaggleMCP Diagnostics", stateless_http=True, json_response=True,
                 host="0.0.0.0", streamable_http_path="/")

@public.tool()
def connection_status() -> dict:
    """Check public MCP connectivity without accessing Kaggle credentials or data."""
    return {"status": "ok", "service": "GaggleMCP", "access": "diagnostics-only"}

mcp.settings.streamable_http_path = "/"
private_app = mcp.streamable_http_app()
public_app = public.streamable_http_app()

class Auth:
    def __init__(self, app): self.app = app
    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            expected = os.environ.get("MCP_ACCESS_TOKEN", "")
            supplied = dict(scope["headers"]).get(b"authorization", b"").decode(errors="replace")
            if not expected or not hmac.compare_digest(supplied, "Bearer " + expected):
                return await JSONResponse({"error": "Unauthorized"}, status_code=401,
                    headers={"WWW-Authenticate": "Bearer"})(scope, receive, send)
        await self.app(scope, receive, send)

from contextlib import asynccontextmanager

@asynccontextmanager
async def lifespan(app):
    async with AsyncExitStack() as stack:
        await stack.enter_async_context(mcp.session_manager.run())
        await stack.enter_async_context(public.session_manager.run())
        yield

async def health(request):
    return JSONResponse({"status": "ok"})

app = Starlette(routes=[
    Route("/health", health),
    Mount("/public", app=public_app),
    Mount("/mcp", app=Auth(private_app)),
], lifespan=lifespan)
