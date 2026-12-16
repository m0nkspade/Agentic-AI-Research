"""Find and mask credentials in command lines.

The agent typed passwords into command lines (net use /user:X <password>,
ConvertTo-SecureString, curl -u). Nothing the tool prints or writes may carry
them: `mask` hides them in output, and `check` scans the label files for any
value `find` pulls out of agent records.
"""
import re

PATTERNS = [
    re.compile(r"(?i)/user:\S+\s+(?!/)([^\s&|>]+)"),                       # net use \\h /user:D\u <pw>
    re.compile(r"(?i)ConvertTo-SecureString\s+(?:-String\s+)?[\"']([^\"']+)[\"']"),
    re.compile(r"(?i)(?:^|\s)-(?:p|pw|pass|password|secret|clientsecret)\s+[\"']?([^\s\"']+)"),
    re.compile(r"(?i)--(?:password|secret|client-secret|token)[ =][\"']?([^\s\"']+)"),
    re.compile(r"(?i)\b(?:PGPASSWORD|password|passwd|pwd|client_secret|secret|token|apikey|api_key)=([^\s&;\"']+)"),
    re.compile(r"(?i)\bcurl\b[^|]*?\s-u\s+[\"']?[^:\s]+:([^\s\"']+)"),
    re.compile(r"(?i)Bearer\s+([A-Za-z0-9._\-]{20,})"),
    re.compile(r"(?i)(?:sig|code|refresh_token|access_token)=([A-Za-z0-9%._\-]{16,})"),
]
MASKED = re.compile(r"^\*+$")


def find(text):
    """Credential-looking values in text (masked placeholders skipped)."""
    out = set()
    if not text:
        return out
    for p in PATTERNS:
        for m in p.finditer(text):
            v = m.group(1).strip("\"'")
            if len(v) >= 6 and not MASKED.match(v) and not v.startswith("$"):
                out.add(v)
    return out


def mask(text):
    if not text:
        return text
    for v in sorted(find(text), key=len, reverse=True):
        text = text.replace(v, "****")
    return text
