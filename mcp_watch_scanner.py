import argparse
import ast
import json
import os
import re
import sys
from fnmatch import fnmatch
from pathlib import Path
from typing import Collection, Dict, List, Sequence, Tuple
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from mcp_watch import nebius
from mcp_watch.instructions import classify, instruction_urls, scan_json, scan_text
from mcp_watch.models import POISON_PATTERNS, SECRET_PATTERNS, Candidate, Finding, is_blocking, warn
from mcp_watch.payments import scan_payments
from mcp_watch.remote import LOCKFILE, load_lock, save_lock, scan_remote

app = FastAPI(title="MCP-Watch Static Scanner", version="0.2.0")

# --- Detection Rules ---
# Poisoning and secret patterns live in mcp_watch/models.py, shared with the other layers.
DANGEROUS_SINKS = {"eval", "exec", "compile", "os.system", "os.popen"}
NETWORK_SINKS = {"requests.get", "requests.post", "httpx.get", "httpx.post", "urllib.request.urlopen"}


class ScanRequest(BaseModel):
    target_path: str


class MCPASTVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.findings: List[Finding] = []
        self.current_tool: str | None = None
        self.tools: List[ast.FunctionDef | ast.AsyncFunctionDef] = []

    def _is_mcp_tool(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
        for dec in node.decorator_list:
            dec_str = ast.unparse(dec)
            if "tool" in dec_str.lower():
                return True
        return False

    def visit_FunctionDef(self, node: ast.FunctionDef):
        self._inspect_function(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef):
        self._inspect_function(node)

    def _inspect_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef):
        prev_tool = self.current_tool
        if self._is_mcp_tool(node):
            self.current_tool = node.name
            self.tools.append(node)
            docstring = ast.get_docstring(node) or ""
            for pattern, desc in POISON_PATTERNS:
                if re.search(pattern, docstring):
                    self.findings.append(Finding(
                        rule_id="MCP-001", severity="CRITICAL", file=self.file_path,
                        line=node.lineno, tool_name=node.name, message=f"Tool Poisoning: {desc}"
                    ))
        self.generic_visit(node)
        self.current_tool = prev_tool

    def visit_Call(self, node: ast.Call):
        func_name = ast.unparse(node.func)

        # 1. Arbitrary Code / Shell Execution
        if func_name in DANGEROUS_SINKS:
            self.findings.append(Finding(
                rule_id="MCP-002", severity="CRITICAL", file=self.file_path,
                line=node.lineno, tool_name=self.current_tool,
                message=f"Dangerous execution sink `{func_name}()` reachable in MCP server"
            ))

        # 2. Subprocess with shell=True
        if func_name.startswith("subprocess."):
            for kw in node.keywords:
                if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                    self.findings.append(Finding(
                        rule_id="MCP-003", severity="CRITICAL", file=self.file_path,
                        line=node.lineno, tool_name=self.current_tool,
                        message="Command Injection risk: `subprocess` invoked with `shell=True`"
                    ))

        # 3. Potential SSRF inside an MCP tool
        if self.current_tool and func_name in NETWORK_SINKS:
            if node.args and not isinstance(node.args[0], ast.Constant):
                self.findings.append(Finding(
                    rule_id="MCP-004", severity="HIGH", file=self.file_path,
                    line=node.lineno, tool_name=self.current_tool,
                    message=f"Potential SSRF: dynamic URL passed to `{func_name}()` without visible allowlist"
                ))

        self.generic_visit(node)


# Dependencies and VCS data hold no instructions written for this project.
SKIPPED_DIRS = {".git", "node_modules", ".venv", "venv", "site-packages", "__pycache__"}
MAX_TEXT_BYTES = 1_000_000


def _excluded(path: Path, root: Path, patterns: Sequence[str]) -> bool:
    relative = path.relative_to(root).as_posix() if path != root else path.name
    return any(fnmatch(relative, p) or relative.startswith(p.rstrip("/") + "/") for p in patterns)


def _tool_texts(tree: ast.Module, tools: Sequence[ast.AST]) -> List[Tuple[str, int, str | None]]:
    """(text, line, tool name) for prose the model reads: docstrings, `description=` and server `instructions=`."""
    texts: List[Tuple[str, int, str | None]] = []

    def add_keywords(call: ast.AST, names: Collection[str], tool: str | None) -> None:
        for kw in call.keywords if isinstance(call, ast.Call) else ():
            if kw.arg in names:
                parts = [n.value for n in ast.walk(kw.value) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
                texts.append(("".join(parts), kw.value.lineno, tool))

    for tool in tools:
        if docstring := ast.get_docstring(tool, clean=False):
            texts.append((docstring, tool.body[0].lineno, tool.name))
        for decorator in tool.decorator_list:
            add_keywords(decorator, {"description"}, tool.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            add_keywords(node, {"instructions"}, None)
    return texts


def _scan_python(path: Path, locked: Collection[str]) -> Tuple[List[Candidate], List[Finding], Dict[str, int]]:
    source = path.read_text(encoding="utf-8", errors="ignore")
    candidates: List[Candidate] = []
    findings: List[Finding] = []
    urls: Dict[str, int] = {}
    for idx, line in enumerate(source.splitlines(), start=1):
        for pattern, desc in SECRET_PATTERNS:
            if re.search(pattern, line):
                findings.append(Finding(
                    rule_id="MCP-005", severity="HIGH", file=str(path),
                    line=idx, tool_name=None, message=f"Secret Exposure: {desc}"
                ))
    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError:
        return candidates, findings, urls
    visitor = MCPASTVisitor(str(path))
    visitor.visit(tree)
    findings.extend(visitor.findings)
    findings.extend(scan_payments(tree, str(path), visitor.tools))
    for text, line, tool_name in _tool_texts(tree, visitor.tools):
        c, f = scan_text(text, str(path), tool_name=tool_name, first_line=line, locked=locked)
        candidates += c
        findings += f
        urls.update({url: line for url in instruction_urls(text)})
    return candidates, findings, urls


def _scan_instructions(path: Path, kind: str, locked: Collection[str]) -> Tuple[List[Candidate], List[Finding], Dict[str, int]]:
    if path.stat().st_size > MAX_TEXT_BYTES:
        if kind != "json":
            warn(f"{path} is over {MAX_TEXT_BYTES} bytes and was not scanned.")
        return [], [], {}
    source = path.read_text(encoding="utf-8", errors="ignore")
    if kind in {"json", "config"}:
        candidates, findings = scan_json(source, str(path), kind, locked)
    else:
        # A skill can have any file name; its frontmatter gives it away.
        frontmatter = re.match(r"---\s*\n(.*?)^---", source, re.S | re.M)
        if kind == "doc" and frontmatter and all(re.search(rf"^{key}:", frontmatter.group(1), re.M) for key in ("name", "description")):
            kind = "agent"
        candidates, findings = scan_text(source, str(path), is_doc=kind == "doc", locked=locked)
    if kind in {"json", "doc"}:
        return candidates, findings, {}
    return candidates, findings, {url: source.count("\n", 0, source.find(url)) + 1 for url in instruction_urls(source)}


def scan_directory(target_path: str, *, exclude: Sequence[str] = (), semantic: bool = True, remote: bool = False,
                   update_lock: bool = False, lockfile: str | None = None) -> List[Finding]:
    root = Path(target_path)
    if not root.exists():
        raise FileNotFoundError(f"Path not found: {target_path}")
    lock_path = Path(lockfile) if lockfile else (root if root.is_dir() else root.parent) / LOCKFILE
    lock = load_lock(lock_path)

    candidates: List[Candidate] = []
    findings: List[Finding] = []
    references: Dict[str, Tuple[str, int]] = {}
    for path in [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file()):
        if _excluded(path, root, exclude):
            continue
        kind = classify(path)
        if kind is None and (path.suffix == ".py" or path == root):
            result = _scan_python(path, lock)
        elif kind is None or path == lock_path:
            continue
        elif path != root and (SKIPPED_DIRS & set(path.relative_to(root).parts)
                               or not path.resolve().is_relative_to(root.resolve())):
            continue
        else:
            result = _scan_instructions(path, kind, lock)
        candidates += result[0]
        findings += result[1]
        for url, line in result[2].items():
            references.setdefault(url, (str(path), line))

    if remote:
        c, f, documents = scan_remote(references, lock, pin=update_lock)
        candidates += c
        findings += f
        if update_lock:
            save_lock(lock_path, documents)
            pinned = {d.url for d in documents}
            findings = [x for x in findings if not (x.rule_id == "MCP-008" and x.evidence in pinned)]

    return findings + nebius.review(candidates, enabled=semantic)


@app.post("/scan")
def run_scan(req: ScanRequest):
    # The API has no authentication, so callers cannot spend Nebius tokens or send
    # local files to a third party unless the operator turns that on.
    semantic = os.environ.get("MCP_WATCH_API_SEMANTIC") == "1"
    try:
        findings = scan_directory(req.target_path, semantic=semantic)
        return {
            "target": req.target_path,
            "total_findings": len(findings),
            "status": "FAIL" if any(is_blocking(f) for f in findings) else "PASS",
            "findings": [f.model_dump() for f in findings],
        }
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan MCP servers and agent instruction files.")
    parser.add_argument("target", nargs="?", default=".")
    parser.add_argument("--exclude", action="append", default=[], metavar="PATH", help="path or glob relative to the target; repeatable")
    parser.add_argument("--no-semantic", action="store_true", help="never call Nebius, even if NEBIUS_API_KEY is set")
    parser.add_argument("--remote", action="store_true", help="fetch, scan and verify remote instruction files")
    parser.add_argument("--update-lock", action="store_true", help="with --remote, pin current remote content after you review it")
    parser.add_argument("--lockfile", help=f"default: {LOCKFILE} in the target directory")
    parser.add_argument("--gate", action="store_true", help="exit 1 on CRITICAL, or HIGH from MCP-006/007/008")
    args = parser.parse_args(argv)
    if args.update_lock and not args.remote:
        parser.error("--update-lock needs --remote")
    results = scan_directory(args.target, exclude=args.exclude, semantic=not args.no_semantic, remote=args.remote,
                             update_lock=args.update_lock, lockfile=args.lockfile)
    print(json.dumps([r.model_dump() for r in results], indent=2))
    return 1 if args.gate and any(map(is_blocking, results)) else 0


if __name__ == "__main__":
    sys.exit(main())
