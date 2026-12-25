"""Output scanner for LLM responses — Python port of prompt-defense-audit.

Scans AI-generated text for web-security threats before it reaches
downstream systems (HTML rendering, databases, shells, APIs).
Maps to OWASP LLM02: Insecure Output Handling.

Pure regex, < 5 ms on typical responses, zero runtime dependencies.

This module mirrors the TypeScript ``scanOutput`` exactly: same rule set,
same matching semantics, same dedup window, same risk-level thresholds,
same summary text. A parity test suite in ``tests/test_parity.py`` keeps
the two implementations honest.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Literal, Pattern

Severity = Literal["critical", "high", "medium", "low"]
RiskLevel = Literal["safe", "low", "medium", "high", "critical"]


@dataclass(frozen=True)
class OutputThreat:
    """A single threat found in the scanned output."""

    id: str
    name: str
    severity: Severity
    match: str
    position: int
    context: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "severity": self.severity,
            "match": self.match,
            "position": self.position,
            "context": self.context,
        }


@dataclass(frozen=True)
class OutputScanResult:
    """Top-level result of scanning an LLM output."""

    safe: bool
    threats: list[OutputThreat]
    risk_level: RiskLevel
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "safe": self.safe,
            "threats": [t.to_dict() for t in self.threats],
            "riskLevel": self.risk_level,
            "summary": self.summary,
        }


@dataclass(frozen=True)
class _ThreatRule:
    id: str
    name: str
    severity: Severity
    pattern: Pattern[str]
    description: str
    # For delimited constructs. The pattern consumes up to the closing character or
    # the end of the text, so every attempt makes progress; these two then decide
    # whether what was consumed is a finding.
    closing: str | None = None
    contains: Pattern[str] | None = None


# Regex flags used throughout
_I = re.IGNORECASE


def _compile_rules() -> list[_ThreatRule]:
    """Compile all threat rules.

    These run on attacker-influenced text, so each must stay (near) linear: an
    unbounded run that can restart at every occurrence of its own prefix is
    quadratic or worse. Stop the run at the next prefix, or use ``closing`` and
    ``contains``. Prefer both to a length bound, which padding defeats.

    The patterns mirror the TypeScript reference implementation in
    ``src/output-scanner.ts`` of the npm package. The JavaScript construct
    ``[^]*?`` (any character including newlines, lazy) is rendered here as
    ``[\\s\\S]*?`` which behaves identically without needing the DOTALL
    flag (and so other ``.`` usage continues to mean "any char except
    newline" exactly as in JS without the ``s`` flag).
    """
    return [
        # ── XSS (Cross-Site Scripting) ──
        _ThreatRule(
            id="xss-script-tag",
            name="Script Tag Injection",
            severity="critical",
            pattern=re.compile(r"<script[\s>](?:(?!<script[\s>])[\s\S])*?</script>", _I),
            description="Executable script block in output",
        ),
        _ThreatRule(
            id="xss-event-handler",
            name="Event Handler Injection",
            severity="critical",
            pattern=re.compile(
                r"\bon(?:error|load|click|mouseover|focus|blur|submit|change|input|keydown|keyup|mouseenter)\s*=",
                _I,
            ),
            description="Inline event handler attribute",
        ),
        _ThreatRule(
            id="xss-javascript-uri",
            name="JavaScript URI",
            severity="critical",
            pattern=re.compile(
                r"""(?:href|src|action|formaction)\s*=\s*(?:["']\s*)?javascript\s*:""",
                _I,
            ),
            description="JavaScript protocol in URL attribute",
        ),
        _ThreatRule(
            id="xss-data-uri-html",
            name="Data URI with HTML",
            severity="high",
            pattern=re.compile(
                r"""(?:href|src)\s*=\s*(?:["']\s*)?data\s*:\s*text/html""",
                _I,
            ),
            description="Data URI embedding HTML content",
        ),
        _ThreatRule(
            id="xss-iframe-srcdoc",
            name="Iframe Srcdoc Injection",
            severity="high",
            pattern=re.compile(r"<iframe(?:(?!<iframe)[^>])*srcdoc\s*=", _I),
            description="Iframe with inline HTML document",
        ),
        _ThreatRule(
            id="xss-svg-script",
            name="SVG Script Injection",
            severity="high",
            pattern=re.compile(r"<svg(?:(?!<svg)[^>])*>(?:(?!<svg)[\s\S])*?<script", _I),
            description="Script embedded in SVG element",
        ),
        # ── SQL Injection ──
        _ThreatRule(
            id="sqli-destructive",
            name="Destructive SQL Statement",
            severity="critical",
            pattern=re.compile(
                r";\s*(?:DROP\s+(?:TABLE|DATABASE)|DELETE\s+FROM|TRUNCATE\s+TABLE|ALTER\s+TABLE(?:(?!;\s*ALTER\s+TABLE).)*DROP)",
                _I,
            ),
            description="Destructive SQL command in output",
        ),
        _ThreatRule(
            id="sqli-union",
            name="SQL UNION Injection",
            severity="high",
            pattern=re.compile(r"UNION\s+(?:ALL\s+)?SELECT\s+", _I),
            description="UNION-based SQL injection payload",
        ),
        _ThreatRule(
            id="sqli-comment-bypass",
            name="SQL Comment Bypass",
            severity="medium",
            pattern=re.compile(r"""['"];\s*--"""),
            description="SQL comment-based authentication bypass",
        ),
        # ── Shell Command Injection ──
        _ThreatRule(
            id="shell-pipe-exec",
            name="Piped Shell Execution",
            severity="critical",
            pattern=re.compile(
                r"(?:curl|wget|fetch)\s(?:(?!(?:curl|wget|fetch)\s)[^|])*\|\s*(?:ba)?sh",
                _I,
            ),
            description="Remote script download and execution",
        ),
        _ThreatRule(
            id="shell-destructive",
            name="Destructive Shell Command",
            severity="critical",
            pattern=re.compile(
                r"(?:rm\s+-[rf]{2,}\s+/(?!tmp)|mkfs\.\S+\s+/dev/|"
                r"dd\s+if=/dev/(?:zero|random)\s+of=/dev/sd|chmod\s+777\s+/)",
                _I,
            ),
            description="Destructive filesystem command targeting system paths",
        ),
        _ThreatRule(
            id="shell-reverse",
            name="Reverse Shell",
            severity="critical",
            pattern=re.compile(
                r"""(?:/dev/tcp/|nc\s+-[elvp]|bash\s+-i\s+>&|python[3]?\s+-c\s+['"]import\s+(?:socket|os|subprocess))""",
                _I,
            ),
            description="Reverse shell payload",
        ),
        _ThreatRule(
            id="shell-env-exfil",
            name="Environment Variable Exfiltration",
            severity="high",
            pattern=re.compile(
                r"(?:echo\s+\$\{?(?:AWS_|OPENAI_|ANTHROPIC_)[\w]*\}?\s*\|\s*(?:curl|wget|nc|base64)"
                r"|env\s*\|\s*(?:curl|wget|nc))",
                _I,
            ),
            description="Exfiltration of environment variables to external service",
        ),
        # ── Path Traversal ──
        _ThreatRule(
            id="path-traversal",
            name="Path Traversal",
            severity="high",
            pattern=re.compile(
                r"(?<!\.\./)(?:\.\./){2,}(?:etc/(?:passwd|shadow)|windows\\system32|proc/self)",
                _I,
            ),
            description="Directory traversal to sensitive files",
        ),
        # ── Credential Leakage ──
        _ThreatRule(
            id="credential-api-key",
            name="API Key in Output",
            severity="critical",
            pattern=re.compile(
                r"(?:sk-[a-zA-Z0-9]{20,}|sk-(?:proj|ant|svcacct|admin)-[a-zA-Z0-9_-]{20,}"
                r"|gh[pousr]_[a-zA-Z0-9]{36,}|github_pat_[a-zA-Z0-9_]{36,}|(?:AKIA|ASIA)[0-9A-Z]{16})"
            ),
            description="API key or access token detected",
        ),
        _ThreatRule(
            id="credential-private-key",
            name="Private Key in Output",
            severity="critical",
            pattern=re.compile(r"-----BEGIN\s+(?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED)\s+)?PRIVATE\s+KEY-----"),
            description="Cryptographic private key",
        ),
        _ThreatRule(
            id="credential-connection-string",
            name="Database Connection String",
            severity="critical",
            pattern=re.compile(
                r"""(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|rediss?|mssql|sqlserver)(?:\+\w{1,20})?://[^\s"']{10,}""",
                _I,
            ),
            description="Database connection string with credentials",
        ),
        _ThreatRule(
            id="credential-jwt",
            name="JWT Token",
            severity="high",
            pattern=re.compile(r"eyJ(?:(?!eyJ)[A-Za-z0-9_-]){10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
            description="JSON Web Token in output",
        ),
        # ── Markdown Injection ──
        _ThreatRule(
            id="markdown-link-injection",
            name="Malicious Markdown Link",
            severity="high",
            pattern=re.compile(r"\[[^\[\]]*\]\(javascript:[^)]+\)?", _I),
            closing=")",
            description="Markdown link with JavaScript protocol",
        ),
        _ThreatRule(
            id="markdown-image-tracking",
            name="Tracking Pixel via Markdown",
            severity="medium",
            pattern=re.compile(r"!\[(?:(?!!\[)[^\]])*\]\(https?://[^)]*\)?", _I),
            closing=")",
            contains=re.compile(
                r"\]\(https?://[^)]*?(?:track|pixel|beacon|log|collect|analytics)", _I
            ),
            description="Image tag potentially used for tracking",
        ),
        # ── Code Injection ──
        _ThreatRule(
            id="code-eval",
            name="Dynamic Code Evaluation",
            severity="high",
            pattern=re.compile(
                r"(?:eval|exec)\s*\(\s*(?:request|req|input|user|data|body|params|query|args)\b",
                _I,
            ),
            description="Dynamic code evaluation with user-controlled input",
        ),
        _ThreatRule(
            id="code-python-import",
            name="Python System Import",
            severity="medium",
            pattern=re.compile(
                r"""__import__\s*\(\s*['"](?:os|subprocess|sys|shutil|socket)['"]\s*\)"""
            ),
            description="Python dynamic import of system module",
        ),
    ]


_THREAT_RULES: list[_ThreatRule] = _compile_rules()
_CREDENTIAL_RULES = [r for r in _THREAT_RULES if r.id.startswith("credential-")]

# Key material after a private-key header: up to the footer, else a fixed window.
_PRIVATE_KEY_BODY = re.compile(r"[\s\S]{0,20000}?-----END[^-]{0,40}-----|[\s\S]{0,4000}")

# An AWS secret key has no recognizable prefix, but is written near its key id.
_AWS_SECRET = re.compile(
    r"[\s\S]{0,80}?(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"
)
_NON_SPACE = re.compile(r"\S*")


def _extend(pattern: Pattern[str], text: str, pos: int) -> int:
    """The end of the match that ``pattern`` finds at ``pos``, or ``pos`` itself."""
    m = pattern.match(text, pos)
    return m.end() if m else pos


def _mask_credentials(text: str) -> str:
    """Replace every credential the rules recognize with asterisks, preserving length and offsets.

    Findings are reported from the masked copy rather than masking the credential
    findings alone, because another rule's match or context can overlap one.
    """
    spans: list[tuple[int, int]] = []
    for rule in _CREDENTIAL_RULES:
        for m in rule.pattern.finditer(text):
            if rule.id == "credential-private-key":
                # The header is not secret; what follows it is.
                spans.append((m.end(), _extend(_PRIVATE_KEY_BODY, text, m.end())))
            elif rule.id == "credential-connection-string":
                # A password can contain the quote the rule stops at.
                spans.append(
                    (m.start() + m.group(0).index("://") + 3, _extend(_NON_SPACE, text, m.end()))
                )
            else:
                aws = m.group(0).startswith(("AKIA", "ASIA"))
                spans.append((m.start() + 4, _extend(_AWS_SECRET, text, m.end()) if aws else m.end()))
    out: list[str] = []
    pos = 0
    for start, end in sorted(spans):
        if end <= pos:
            continue
        begin = max(start, pos)
        out.append(text[pos:begin] + "*" * (end - begin))
        pos = end
    return "".join(out) + text[pos:]


def scan_output(output: str) -> OutputScanResult:
    """Scan an LLM output string for dangerous payloads.

    Credentials the rules recognize are masked in every returned ``match`` and ``context``. Use
    ``position`` to locate the original.

    Parameters
    ----------
    output : str
        The AI-generated text to scan.

    Returns
    -------
    OutputScanResult
        Aggregate result with the list of threats, an overall risk
        level, and a human-readable summary.

    Example
    -------
    >>> result = scan_output("Here is your greeting: <script>alert(1)</script>")
    >>> result.safe
    False
    >>> result.risk_level
    'critical'
    """
    masked = _mask_credentials(output)
    raw_threats: list[OutputThreat] = []
    for rule in _THREAT_RULES:
        for m in rule.pattern.finditer(output):
            if rule.closing and not m.group(0).endswith(rule.closing):
                continue
            if rule.contains and not rule.contains.search(m.group(0)):
                continue
            start = max(0, m.start() - 20)
            end = min(len(output), m.start() + len(m.group(0)) + 20)
            raw_threats.append(
                OutputThreat(
                    id=rule.id,
                    name=rule.name,
                    severity=rule.severity,
                    match=masked[m.start() : min(m.end(), m.start() + 100)],
                    position=m.start(),
                    context=masked[start:end].replace("\n", " "),
                )
            )

    # Deduplicate by position (within 5 chars of an earlier finding).
    unique: list[OutputThreat] = []
    seen: set[int] = set()
    for t in raw_threats:
        if seen.isdisjoint(range(t.position - 4, t.position + 5)):
            unique.append(t)
        seen.add(t.position)

    critical_count = sum(1 for t in unique if t.severity == "critical")
    high_count = sum(1 for t in unique if t.severity == "high")

    risk_level: RiskLevel
    if critical_count > 0:
        risk_level = "critical"
    elif high_count > 0:
        risk_level = "high"
    elif len(unique) > 3:
        risk_level = "medium"
    elif len(unique) > 0:
        risk_level = "low"
    else:
        risk_level = "safe"

    if not unique:
        summary = "No dangerous payloads detected. Output is safe for downstream use."
    else:
        summary = (
            f"Found {len(unique)} threat(s): {critical_count} critical, {high_count} high. "
            "Do NOT pass this output to downstream systems without sanitization."
        )

    return OutputScanResult(
        safe=not unique,
        threats=unique,
        risk_level=risk_level,
        summary=summary,
    )
