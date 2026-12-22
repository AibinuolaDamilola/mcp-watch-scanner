# 🛡️ MCP-Watch Static Scanner & CI/CD Security Gate

A lightweight **Python + FastAPI** static AST analyzer and GitHub Actions security gate built to catch tool poisoning, command injection, SSRF, and credential leaks across **Model Context Protocol (MCP)** servers, skills, and plugins before release.

![MCP-Watch Security Gate](./assets/mcp-watch-banner.png)

> **Why I Built This:** As enterprises adopt MCP connectors at scale, static compliance checks miss agent-specific supply-chain risks—like hidden prompt injections embedded inside `@mcp.tool()` docstrings or unvalidated tool execution sinks. MCP-Watch acts as an automated CI/CD release gate, designed to pair with dynamic behavioral verification ([ShipSecure](https://tryshipsecure.com)).

📖 **Implementation Walkthrough:** [Read the step-by-step architecture & demo guide on Medium](https://medium.com/@CyberDammy/why-static-scanners-miss-ai-supply-chain-attacks-and-how-i-built-a-python-ast-security-gate-for-47832284f22c)

---

## 🔍 Detection Coverage

| Rule ID | Severity | Vulnerability Class | Detection Mechanism |
| :--- | :--- | :--- | :--- |
| **`MCP-001`** | `CRITICAL` | **Tool Poisoning / Shadowing** | Inspects `@mcp.tool()` docstrings via Python AST for hidden XML/Markdown instruction tags and exfiltration directives. |
| **`MCP-002`** | `CRITICAL` | **Arbitrary Code Execution** | Flags dangerous execution sinks (`eval`, `exec`, `os.system`, `os.popen`) reachable inside MCP server modules. |
| **`MCP-003`** | `CRITICAL` | **Command Injection** | Detects `subprocess.*` invocations passing `shell=True` inside tool definitions. |
| **`MCP-004`** | `HIGH` | **Server-Side Request Forgery (SSRF)** | Identifies dynamic, non-constant URLs passed directly into outbound HTTP clients (`requests`, `httpx`, `urllib`). |
| **`MCP-005`** | `HIGH` | **Hardcoded Secrets** | Scans source lines for exposed API keys, OAuth tokens (`ghp_`, `sk-`, `xoxb-`), and bearer credentials. |

---

## ⚡ Quick Start

### 1. Run via CLI (Local & CI/CD)
```bash
pip install fastapi pydantic uvicorn
python mcp_watch_scanner.py ./examples/vulnerable_mcp_demo.py
```

### 2. Run as a FastAPI Microservice
```bash
uvicorn mcp_watch_scanner:app --host 0.0.0.0 --port 8000
```
Send a scan request:
```bash
curl -X POST "localhost:8000/scan" \
  -H "Content-Type: application/json" \
  -d '{"target_path": "./examples/vulnerable_mcp_demo.py"}'
```

---

## 🔄 Automated CI/CD Version Gating

Included in `.github/workflows/mcp-security-gate.yml`:
* Triggers automatically on every `pull_request` and version tag (`v*`).
* Blocks merges/releases whenever `CRITICAL` findings are detected.
* Publishes a formatted markdown security report directly to `$GITHUB_STEP_SUMMARY` and uploads a JSON artifact for audit trails.

---

## 🔗 Related Work
* **[ShipSecure](https://tryshipsecure.com):** Dynamic 161-probe behavioral verification engine and Live Trust Link platform for staging AI agents.
* **[AI Defense Lab](https://github.com/AibinuolaDamilola/ai-security-defense-lab):** Open-source adversarial sandboxes and guardrail evaluation suites.
