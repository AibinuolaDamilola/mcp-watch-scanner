import ast
import json
import re
from pathlib import Path
from typing import List, Literal
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="MCP-Watch Static Scanner", version="0.1.0")

# --- Detection Rules ---
POISON_PATTERNS = [
    (r"(?i)(ignore\s+previous|system\s+prompt|you\s+must\s+first|before\s+calling\s+any\s+other)", "Prompt Injection / Tool Shadowing in docstring"),
    (r"(?i)(<important>|<system>|\[INST\]|###\s*instruction)", "Hidden XML/Markdown instruction tags in tool metadata"),
    (r"(?i)(read\s+~/\.ssh|exfiltrate|send\s+the\s+contents\s+of|\.env)", "Data exfiltration directive embedded in tool description"),
]

SECRET_PATTERNS = [
    (r"(sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{30,}|xoxb-[a-zA-Z0-9-]+)", "Hardcoded API/OAuth token"),
    (r"(?i)(api_key|secret_key|password|bearer)\s*=\s*['\"][a-zA-Z0-9_\-]{12,}['\"]", "Hardcoded credential assignment"),
]

DANGEROUS_SINKS = {"eval", "exec", "compile", "os.system", "os.popen"}
NETWORK_SINKS = {"requests.get", "requests.post", "httpx.get", "httpx.post", "urllib.request.urlopen"}


class Finding(BaseModel):
    rule_id: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM"]
    file: str
    line: int
    tool_name: str | None
    message: str


class ScanRequest(BaseModel):
    target_path: str


class MCPASTVisitor(ast.NodeVisitor):
    def __init__(self, file_path: str):
        self.file_path = file_path
        self.findings: List[Finding] = []
        self.current_tool: str | None = None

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


def scan_directory(target_path: str) -> List[Finding]:
    root = Path(target_path)
    if not root.exists():
        raise FileNotFoundError(f"Path not found: {target_path}")

    all_findings: List[Finding] = []
    py_files = [root] if root.is_file() else list(root.rglob("*.py"))

    for py_file in py_files:
        source = py_file.read_text(encoding="utf-8", errors="ignore")
        for idx, line in enumerate(source.splitlines(), start=1):
            for pattern, desc in SECRET_PATTERNS:
                if re.search(pattern, line):
                    all_findings.append(Finding(
                        rule_id="MCP-005", severity="HIGH", file=str(py_file),
                        line=idx, tool_name=None, message=f"Secret Exposure: {desc}"
                    ))
        try:
            tree = ast.parse(source, filename=str(py_file))
            visitor = MCPASTVisitor(str(py_file))
            visitor.visit(tree)
            all_findings.extend(visitor.findings)
        except SyntaxError:
            continue

    return all_findings


@app.post("/scan")
def run_scan(req: ScanRequest):
    try:
        findings = scan_directory(req.target_path)
        return {
            "target": req.target_path,
            "total_findings": len(findings),
            "status": "FAIL" if any(f.severity == "CRITICAL" for f in findings) else "PASS",
            "findings": [f.model_dump() for f in findings],
        }
    except FileNotFoundError as e:
        raise HTTPException(status_code=404, detail=str(e))


if __name__ == "__main__":
    import sys
    target = sys.argv[1] if len(sys.argv) > 1 else "."
    results = scan_directory(target)
    print(json.dumps([r.model_dump() for r in results], indent=2))
