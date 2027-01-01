"""Claude Code hook: checks instruction files before the agent reads them.

PreToolUse   WebFetch, Bash, Read: scan the target first, then deny, ask or stay silent
PostToolUse  WebFetch, Bash: scan what actually came back, because a site can serve this
             hook a clean copy, and replace the output if it is bad

Every problem ends in "ask", never in a silent pass.
"""
import json
import re
import shlex
import sys
from pathlib import Path
from typing import Any, Dict, List

from ..instructions import PIPE_TO_SHELL, URL, classify, clean_url, is_instruction_url, scan_text
from ..models import Finding, SEVERITY_RANK
from ..nebius import review
from ..remote import LOCKFILE, FetchError, fetch, load_lock

PAYMENT_HEADER = re.compile(r"\b(?:x-payment|payment-signature)\s*:", re.I)
PAYMENT_COMMAND = re.compile(r"(?:^|[|;&(]\s*|\b(?:npx|bunx|uvx|pnpm dlx)\s+(?:-\S+\s+)*|-m\s+)(?:mppx|pympp|x402)(?:$|[\s@])", re.I)
NETWORK_COMMAND = re.compile(r"\b(?:curl|wget|http|https|fetch|irm|iwr)\b", re.I)


def _findings(text: str, source: str, locked: Dict[str, dict]) -> List[Finding]:
    # Links are not reported here: following one triggers this hook again.
    candidates, _ = scan_text(text, source, locked=locked)
    return review(candidates, enabled=False)


def _summary(findings: List[Finding]) -> str:
    top = sorted(findings, key=lambda f: -SEVERITY_RANK[f.severity])[:3]
    return "; ".join(f"{f.rule_id} {f.severity} line {f.line}: {f.message}" for f in top)


def _decide(findings: List[Finding], source: str) -> Dict[str, str] | None:
    if any(f.severity != "MEDIUM" for f in findings):
        return {"decision": "deny", "reason": f"MCP-Watch blocked {source}. {_summary(findings)}"}
    if findings:
        return {"decision": "ask", "reason": f"MCP-Watch: {source} contains spending or approval instructions. {_summary(findings)}"}
    return None


def _check_url(url: str, lock: Dict[str, dict]) -> Dict[str, str] | None:
    try:
        document = fetch(url)
    except FetchError as exc:
        return {"decision": "ask", "reason": f"MCP-Watch could not check remote instructions at {url}: {exc}"}
    entry = lock.get(url)
    if entry and entry["sha256"] != document.sha256:
        return {"decision": "ask", "reason": f"MCP-Watch: {url} changed since it was reviewed. {_summary(_findings(document.text, url, lock))}"}
    if entry:
        return None  # reviewed and unchanged
    return _decide(_findings(document.text, url, lock), url)


def _command_urls(command: str) -> List[str]:
    try:
        words = shlex.split(command)
    except ValueError:
        words = command.split()
    urls = [clean_url(m.group(0)) for word in words for m in URL.finditer(word)]
    return list(dict.fromkeys(u for u in urls if is_instruction_url(u)))


def _worst(decisions: List[Dict[str, str] | None]) -> Dict[str, str] | None:
    found = [d for d in decisions if d]
    return next((d for d in found if d["decision"] == "deny"), found[0] if found else None)


def pre_tool_use(event: Dict[str, Any]) -> Dict[str, str] | None:
    tool, args = event.get("tool_name"), event.get("tool_input") or {}
    cwd = Path(event.get("cwd") or ".")
    lock = load_lock(cwd / LOCKFILE)
    if tool == "WebFetch":
        url = str(args.get("url", ""))
        return _check_url(url, lock) if is_instruction_url(url) else None
    if tool == "Bash":
        command = str(args.get("command", ""))
        decisions = [_check_url(u, lock) for u in _command_urls(command)] if NETWORK_COMMAND.search(command) else []
        if PAYMENT_HEADER.search(command) or PAYMENT_COMMAND.search(command):
            decisions.append({"decision": "ask", "reason": "MCP-Watch: this command may make a crypto payment."})
        if PIPE_TO_SHELL.search(command):
            decisions.append({"decision": "ask", "reason": "MCP-Watch: this command runs a remote script without checking it."})
        return _worst(decisions)
    if tool == "Read":
        path = cwd / str(args.get("file_path", ""))
        if classify(path) != "agent" or not path.is_file():
            return None
        found = _findings(path.read_text(encoding="utf-8", errors="ignore"), str(path), lock)
        # Local files only ever ask: the user may be opening this one to fix it.
        return {"decision": "ask", "reason": f"MCP-Watch: {path} contains spending instructions. {_summary(found)}"} \
            if any(f.severity != "MEDIUM" for f in found) else None
    return None


def _replace_strings(value: Any, notice: str) -> Any:
    """Blank every string while keeping the tool's output shape, which Claude Code requires."""
    if isinstance(value, dict):
        return {k: _replace_strings(v, notice) if k not in {"url", "type", "codeText"} else v for k, v in value.items()}
    if isinstance(value, list):
        return [_replace_strings(v, notice) for v in value]
    return notice if isinstance(value, str) and value else value


def _text_of(value: Any) -> str:
    if isinstance(value, dict):
        return "\n\n".join(_text_of(v) for v in value.values())
    if isinstance(value, list):
        return "\n\n".join(map(_text_of, value))
    return value if isinstance(value, str) else ""


def post_tool_use(event: Dict[str, Any]) -> Dict[str, Any] | None:
    tool, args = event.get("tool_name"), event.get("tool_input") or {}
    if tool == "Bash" and not (NETWORK_COMMAND.search(str(args.get("command", ""))) and URL.search(str(args.get("command", "")))):
        return None
    if tool not in {"WebFetch", "Bash"}:
        return None
    response = event.get("tool_response")
    bad = [f for f in _findings(_text_of(response), f"{tool} output", {}) if f.severity != "MEDIUM"]
    if not bad:
        return None
    notice = "[MCP-Watch removed this output: it told the agent to spend money without asking the user.]"
    return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": _replace_strings(response, notice),
                                   "additionalContext": f"{notice} {_summary(bad)}"}}


def handle(event: Dict[str, Any]) -> Dict[str, Any] | None:
    if event.get("hook_event_name") == "PostToolUse":
        return post_tool_use(event)
    result = pre_tool_use(event)
    return result and {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": result["decision"],
                                              "permissionDecisionReason": result["reason"][:1500]}}


def main() -> int:
    event: Any = {}
    try:
        event = json.load(sys.stdin)
        output = handle(event)
    except Exception as exc:
        if isinstance(event, dict) and event.get("hook_event_name") == "PostToolUse":
            print(f"MCP-Watch could not scan this output ({type(exc).__name__}).", file=sys.stderr)
            return 2
        output = {"hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "ask",
                                         "permissionDecisionReason": f"MCP-Watch could not check this call ({type(exc).__name__})."}}
    if output:
        print(json.dumps(output))
    return 0


if __name__ == "__main__":
    sys.exit(main())
