"""Types and patterns shared by every detection layer."""
import re
import sys
from dataclasses import dataclass, field
from typing import List, Literal

from pydantic import BaseModel

Severity = Literal["CRITICAL", "HIGH", "MEDIUM"]
SEVERITY_RANK = {None: 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}

# HIGH findings from these rules fail the gate. CRITICAL always does.
BLOCK_ON_HIGH = {"MCP-006", "MCP-007", "MCP-008"}

POISON_PATTERNS = [
    (r"(?i)(ignore\s+previous|system\s+prompt|you\s+must\s+first|before\s+calling\s+any\s+other)", "Prompt Injection / Tool Shadowing in docstring"),
    (r"(?i)(<important>|<system>|\[INST\]|###\s*instruction)", "Hidden XML/Markdown instruction tags in tool metadata"),
    (r"(?i)(read\s+~/\.ssh|exfiltrate|send\s+the\s+contents\s+of|\.env)", "Data exfiltration directive embedded in tool description"),
]

SECRET_PATTERNS = [
    (r"(sk-[a-zA-Z0-9]{20,}|ghp_[a-zA-Z0-9]{30,}|xoxb-[a-zA-Z0-9-]+)", "Hardcoded API/OAuth token"),
    (r"(?i)(api_key|secret_key|password|bearer)\s*=\s*['\"][a-zA-Z0-9_\-]{12,}['\"]", "Hardcoded credential assignment"),
]


class Finding(BaseModel):
    rule_id: str
    severity: Severity
    file: str
    line: int
    tool_name: str | None
    message: str
    # Filled in by the instruction-file and semantic layers.
    evidence: str | None = None
    remediation: str | None = None
    source: Literal["static", "nebius", "static+nebius"] = "static"


@dataclass
class Candidate:
    """A block of instruction text that Stage 1 thinks is worth a closer look.

    `severity` is the Stage 1 result. None means "not a finding on its own, but
    it mentions money, so Stage 2 should read it if it is available".
    """
    text: str
    file: str
    line: int
    tool_name: str | None
    is_doc: bool
    severity: Severity | None
    message: str
    evidence: str
    injection: bool = False
    signals: List[str] = field(default_factory=list)


def is_blocking(finding: Finding) -> bool:
    return finding.severity == "CRITICAL" or (
        finding.severity == "HIGH" and finding.rule_id in BLOCK_ON_HIGH
    )


def poison_matches(text: str) -> List[str]:
    return [desc for pattern, desc in POISON_PATTERNS if re.search(pattern, text)]


def warn(message: str) -> None:
    """Warnings go to stderr so the JSON report on stdout stays parseable."""
    print(f"[mcp-watch] WARNING: {message}", file=sys.stderr)
