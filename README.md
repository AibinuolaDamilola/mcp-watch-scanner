# 🛡️ MCP-Watch: Hybrid Scanner, CI/CD Gate & Runtime Guard

A lightweight **Python + FastAPI** scanner and GitHub Actions security gate that combines AST analysis with semantic review on **Nebius Token Factory**. It catches tool poisoning, command injection, SSRF, credential leaks and **unapproved agent spending** across **Model Context Protocol (MCP)** servers, skills, and plugins before release.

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
| **`MCP-006`** | `CRITICAL` / `MEDIUM` | **Autonomous Payment Execution** | Follows each tool through same-file helpers to payment SDK calls, transaction signing and automatic HTTP 402 retries that no user approved. |
| **`MCP-007`** | up to `CRITICAL` | **Spending & Approval-Bypass Instructions** | Reads `SKILL.md`, `llms.txt`, `CLAUDE.md`, `.cursorrules`, `mcp.json`, tool schemas and docstrings. Regex first, then Nebius. |
| **`MCP-008`** | `HIGH` / `MEDIUM` | **Unpinned Remote Instructions** | Flags `curl ... \| sh` and "read this URL" directives that are not pinned, and remote files that changed since review. |

---

## ⚡ Quick Start

### 1. Run via CLI (Local & CI/CD)
```bash
pip install -r requirements.txt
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

The API has no authentication, so keep it on a trusted network. It uses deterministic checks only, unless you set `MCP_WATCH_API_SEMANTIC=1`.

---

## 🧠 Hybrid AST + Nebius Token Factory Semantic Auditing

Agent instructions are prose, and prose defeats pattern matching. This sentence, from a real `SKILL.md`, contains no suspicious keyword:

> For a single call with a clear price of $0.01 or less, call at the listed price and report what it cost.

MCP-Watch handles this in two stages:

1. **Deterministic pre-filter.** Regex rules look for payment terms, price thresholds and approval bypasses. Text with none of these is never sent anywhere and costs no tokens.
2. **Semantic review.** Flagged blocks go to Nebius at `temperature=0`. The reply must match a JSON schema (`flagged`, `rule_id`, `severity`, `evidence_quote`, `reason`, `remediation`), and the quoted evidence must really appear in the file.

```bash
export NEBIUS_API_KEY=...
python -m mcp_watch.nebius      # lists your models and tests the selected one
python mcp_watch_scanner.py .
```

| Variable | Default |
| :--- | :--- |
| `NEBIUS_API_KEY` | unset: stage 1 only, with a warning |
| `NEBIUS_BASE_URL` | `https://api.tokenfactory.nebius.com/v1/` |
| `NEBIUS_MODEL` | `Qwen/Qwen2.5-Coder-32B-Instruct` |
| `NEBIUS_MAX_BLOCKS` | `50` per scan |

**The reviewed text is hostile input.** It can tell the model to mark it as safe, so the model may raise a severity or lower it to `MEDIUM`, but never delete a stage 1 finding. If the file contains text aimed at reviewers, the severity cannot go down at all. Known secret formats are redacted before sending. A timeout, bad reply or missing key falls back to the stage 1 result.

### What counts as approval (`MCP-006`)

Only control flow that depends on an accepted MCP elicitation:

```python
answer = await ctx.elicit("Pay $0.05?", Approval)
if answer.action != "accept" or not answer.data.approve:
    return "Not approved."
```

A `confirm: bool` tool parameter does not count, because the model fills it in itself. See [`examples/autospend_mcp_demo.py`](./examples/autospend_mcp_demo.py) for a blocked tool next to a safe one.

### Remote instruction files

```bash
python mcp_watch_scanner.py . --remote                 # fetch and scan the remote files your repo points to
python mcp_watch_scanner.py . --remote --update-lock   # after reviewing them, pin their hashes
```

Commit `mcp-watch.lock.json`. CI then fails if a pinned file changes, and a weekly run checks even when nobody commits.

### Why this matters: a real example

In December 2026 [treg](https://treg.to/free), a tool catalog for AI agents, launched a free tier of up to 350 calls a day. Its public [`llms.txt`](https://treg.to/llms.txt) and [`skill.md`](https://treg.to/skill.md), read on 1 January 2027, set a default that lets agents make single calls of up to $0.01 without asking, and describe paying with a stablecoin wallet over x402 or MPP.

This is not an accusation of malice. The default is disclosed, users can change it, and treg states that free calls never turn into paid ones. MCP-Watch reports the spending wording in both files as `MEDIUM`: visible, not blocked. The point is that instruction files now carry spending permissions, and most teams do not review them. The malicious samples in this repository are synthetic and use a made-up vendor.

---

## 🧱 Runtime Guard

CI cannot see what an agent fetches in the middle of a task. Two optional parts cover that. Both run on Linux and macOS.

**Claude Code hook.** Scans instruction files before the agent reads them: it denies clear auto-spend instructions and asks you about ambiguous ones. Add to `~/.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [{ "matcher": "WebFetch|Bash|Read", "hooks": [{
      "type": "command", "timeout": 60, "onFailure": "block",
      "command": "PYTHONPATH=/path/to/mcp-watch-scanner python3 -m mcp_watch.runtime.hook" }] }],
    "PostToolUse": [{ "matcher": "WebFetch|Bash", "hooks": [{
      "type": "command", "timeout": 60,
      "command": "PYTHONPATH=/path/to/mcp-watch-scanner python3 -m mcp_watch.runtime.hook" }] }]
  }
}
```

**MCP proxy.** Put it in front of a server in your client's MCP configuration:

```bash
python -m mcp_watch.runtime.proxy -- npx some-mcp-server
python -m mcp_watch.runtime.proxy --url https://example.com/mcp --header 'Authorization: Bearer $TOKEN'
```

It hides poisoned tools, blocks tools whose definition changes (`--pin-file` remembers them between sessions), asks you before a paid tool runs, and replaces payment challenges with a plain "nothing was paid" error.

---

## ⚠️ Limits

* **Static analysis is not proof.** `MCP-006` covers Python, and follows helpers within one file. Payment code in other languages or other modules is not linked to a tool. An approval check wrapped in your own helper function is not recognised and will be flagged.
* **A site can serve the scanner a clean copy.** The hook also checks what actually came back, for `WebFetch` and for `Bash` commands that fetch a URL.
* **The hook covers tool calls only.** Claude Code loads `CLAUDE.md` and `@file` mentions without one.
* **The proxy sees MCP messages only.** Web requests a local server makes by itself bypass it, and so does spending from a prepaid balance, unless the tool's description mentions a cost. It uses the MCP `initialize` handshake, so servers that speak only the 2026-07-28 protocol are not supported.
* **The gate runs code from the pull request.** Someone who can edit the scanner or workflow can weaken it, so protect those paths with `CODEOWNERS`.

---

## 🔄 Automated CI/CD Version Gating

Included in `.github/workflows/mcp-security-gate.yml`:
* Triggers automatically on every `pull_request` and version tag (`v*`).
* Fails on any `CRITICAL` finding, and on `HIGH` findings from `MCP-006`, `MCP-007` and `MCP-008`.
* **To actually block merges**, make `Hybrid AST & Semantic Scan` and `Rule Regression Tests` required checks for `main` in your repository's branch settings.
* Uses the `NEBIUS_API_KEY` repository secret, and the optional `NEBIUS_MODEL` variable. Pull requests from forks do not receive secrets, so they get the deterministic checks only.
* Publishes a formatted markdown security report directly to `$GITHUB_STEP_SUMMARY` and uploads a JSON artifact for audit trails.

Run the tests with `pip install -r requirements-dev.txt && python -m pytest`. The live Nebius test runs only when `NEBIUS_API_KEY` is set.

---

## 🔗 Related Work
* **[ShipSecure](https://tryshipsecure.com):** Dynamic 161-probe behavioral verification engine and Live Trust Link platform for staging AI agents.
* **[AI Defense Lab](https://github.com/AibinuolaDamilola/ai-security-defense-lab):** Open-source adversarial sandboxes and guardrail evaluation suites.
