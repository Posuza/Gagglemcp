import os
import re
import subprocess
import tempfile
import json
import base64
from pathlib import Path
from fastmcp import FastMCP
from private_oauth import PrivateOAuth
from fastmcp.server.dependencies import get_access_token
from fastmcp.exceptions import ToolError
from starlette.requests import Request
from starlette.responses import JSONResponse

# OAuth credentials must be supplied in the Render environment, never in Git.
base_url = os.environ["MCP_PUBLIC_URL"].rstrip("/")
allowed_login = os.environ["GITHUB_ALLOWED_LOGIN"].strip().casefold()
if not base_url.startswith("https://") or not allowed_login:
    raise RuntimeError("Configure HTTPS MCP_PUBLIC_URL and GITHUB_ALLOWED_LOGIN")

auth = PrivateOAuth(base_url, allowed_login)

mcp = FastMCP("Kaggle Motion Studio", auth=auth)

def require_owner():
    token = get_access_token()
    login = (token.claims or {}).get("login") if token else None
    if not isinstance(login, str) or login.casefold() != allowed_login:
        raise ToolError("This private Kaggle server is restricted to its owner.")


def run(args, cwd=None):
    require_owner()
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
def submit_notebook(notebook: str, python_source: str, title: str, gpu: bool = False, dataset_sources: list[str] | None = None, kernel_sources: list[str] | None = None) -> dict:
    """Submit a private Python script notebook, optionally requesting GPU and attaching datasets or other notebook outputs. Legacy callers may use kernel:owner/slug in dataset_sources."""
    import json
    if len(python_source) > 200000:
        raise ValueError("Source too large")
    datasets = []
    kernels = [slug(x) for x in (kernel_sources or [])]
    for source in (dataset_sources or []):
        if source.startswith("kernel:"):
            kernels.append(slug(source.removeprefix("kernel:")))
        else:
            datasets.append(slug(source))
    datasets = list(dict.fromkeys(datasets))
    kernels = list(dict.fromkeys(kernels))
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp)
        (p/"main.py").write_text(python_source)
        (p/"kernel-metadata.json").write_text(json.dumps({"id":slug(notebook),"title":title,"code_file":"main.py","language":"python","kernel_type":"script","is_private":True,"enable_gpu":gpu,**({"machine_shape":"NvidiaTeslaT4"} if gpu else {}),"enable_internet":True,"dataset_sources":datasets,"competition_sources":[],"kernel_sources":kernels}))
        args = ["kernels","push","-p",tmp]
        if gpu:
            args.extend(["--accelerator", "NvidiaTeslaT4"])
        return run(args)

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

# FastMCP exposes OAuth discovery, authorization and token routes.
@mcp.custom_route("/health", methods=["GET"])
async def health(request: Request):
    return JSONResponse({"status": "ok"})

app = mcp.http_app(path="/mcp", stateless_http=True)
