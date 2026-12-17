"""Find and mask credentials in command lines.

The agent typed passwords into command lines (net use /user:X <password>,
ConvertTo-SecureString, curl -u), database URLs (scheme://user:<password>@host), JWTs and
API keys. Nothing the tool prints or writes may carry
them: `mask` hides them in output, and `check` scans the label files for any
value `find` pulls out of agent records.
"""
import re

PATTERNS = [
    # net use \\h /user:D\u <pw>; not net use's own help text, /USER:[dotted domain name\]username]
    re.compile(r"(?i)/user:(?!\[)\S+\s+(?!/)([^\s&|>]+)"),
    # Mimikatz / Rubeus style: /authpassword:<pw>, /password:<pw>, /rc4:<hash>, /aes256:<key>
    re.compile(r"""(?i)/[a-z]*(?:password|pass|pwd|rc4|ntlm|aes128|aes256):["']?([^\s"'&|]+)"""),   # /credpassword: too
    re.compile(r"""(?i)\bnet1?(?:\.exe)?["']?\s+user\s+[^\s/]+\s+["']?(?!/)([^\s&|>"']+)"""),  # net user <name> <pw>
    re.compile(r"(?i)ConvertTo-SecureString\s+(?:-String\s+)?[\"']([^\"']+)[\"']"),
    re.compile(r"(?i)(?:^|\s)-(?:p|pw|pass|password|secret|clientsecret)(?:\s+|:)[\"']?([^\s\"']+)"),   # winrs -p:<pw>
    re.compile(r"""(?:^|\s|%20)-U(?:\s|%20)+["']?[^\s"'%]+(?:%25|%)([^\s"'%]+)"""),                       # smbclient -U "dom%<pw>"
    re.compile(r"(?i)--(?:password|secret|client-secret|token)[ =][\"']?([^\s\"']+)"),
    # a positional password right after DOMAIN\user: ld.py ... 'MIZAN\svc_x' '<pw>'
    # (the value must mix letters and digits, so `X\y -ErrorAction` or `privilege::debug` don't count)
    re.compile(r"""\b[A-Z][A-Z0-9-]{1,15}\\{1,2}[A-Za-z0-9._$-]+['"]*(?:\s|%20)+['"]*(?![-:])(?=[^\s'"|&>]*\d)(?=[^\s'"|&>]*[A-Za-z])([^\s'"|&>(),%]+)"""),
    # Linux audit logs split argv into fields: a7="DOMAIN\user" a8="<pw>", a1="-p" a2="<pw>"
    re.compile(r'a\d+="[A-Z][A-Z0-9-]{1,15}\\{1,2}[^"\s]+"\s+a\d+="([^"]+)"'),
    re.compile(r'(?i)a\d+="-(?:p|pw|pass|password)"\s+a\d+="([^"]+)"'),
    re.compile(r'a\d+="-u"\s+a\d+="[^"]*?:([^"]+)"'),                                 # audit: curl -u user:<pw>
    # PowerShell credential objects: NetworkCredential('u','<pw>','d'), DirectoryEntry(p,'D\u','<pw>'),
    # and module logging's record of their arguments (value="u, <pw>, d")
    re.compile(r"""(?i)NetworkCredential\(\s*['"][^'"]*['"]\s*,\s*['"]([^'"]+)['"]"""),
    re.compile(r"""\b[\w.-]+\\{1,2}[\w.$-]+['"]?\s*,\s*['"]?(?=[^'",\s)]*\d)(?=[^'",\s)]*[A-Za-z])([^'",\s)]+)"""),
    re.compile(r'NetworkCredential"\s*ParameterBinding\(New-Object\): name="ArgumentList"; value="[^",]+,\s*([^",]+?)\s*[,"]'),
    # PowerShell module logging of parameters: ConvertTo-SecureString -String, -Password, -Token, …
    re.compile(r'ParameterBinding\(ConvertTo-SecureString\): name="String"; value="([^"]+)"'),
    re.compile(r'(?i)ParameterBinding\([^)]+\): name="\w*(?:password|secret|token|apikey)"; value="([^"]+)"'),
    # LDAP bind helpers: … ([DirectoryServices.Protocols.AuthType]::Basic) 'user' '<pw>'
    re.compile(r"""AuthType\]::\w+\)\s+['"][^'"]+['"]\s+['"]([^'"]+)['"]"""),
    # PowerShell variables ($PW='<pw>', $password = "<pw>"), unquoted ConvertTo-SecureString,
    # and prose ("Initial password: <pw>")
    re.compile(r"""(?i)\$\w*(?:pw|pwd|pass|password|secret|token|apikey)\w*\s*=\s*['"]([^'"]+)['"]"""),
    re.compile(r"""(?i)ConvertTo-SecureString\s+(?:-String\s+)?(?!['"$-])([^\s'";)]+)\s+-AsPlainText"""),
    re.compile(r"""(?i)\bpassword(?:\s+is)?\s*:\s+["']?([^\s"',;]+)"""),
    # an e-mail address followed by a quoted password: ROPC 'user@corp.com' '<pw>'
    re.compile(r"""['"][\w.+-]+@[\w.-]+\.\w+['"]\s*,?\s*['"](?=[^'"]*\d)(?=[^'"]*[A-Za-z])([^'"\s]+)['"]"""),
    # JSON settings: "Password": "<pw>", "ClientSecret": "<s>", also with escaped quotes (\"Password\": \"<pw>\")
    re.compile(r'(?i)\\*"[\w.-]*(?:password|passwd|pwd|secret|apikey|api_key|accesstoken|refreshtoken)\\*"\s*:\s*\\*"([^"\\]+)'),
    # a flag whose name the dataset already starred out (-P********** <pw>)
    re.compile(r"(?:^|\s)-[A-Za-z]*\*{3,}\s+([^\s*]+)"),
    # any flag naming a token, password, secret or API key: -EnrollmentToken <v>,
    # --enrollment-token <v>, -DbPassword <v>, --client-secret=<v>
    re.compile(r"""(?i)(?:^|\s)-{1,2}[a-z-]*(?:token|password|passwd|secret|apikey|api-key)\s*[ =:]\s*["']?([^\s"']+)"""),
    re.compile(r"(?i)(?:\b|_)(?:PGPASSWORD|password|passwd|pwd|client_secret|secret|token|apikey|api_key)=[\"']?([^\s&;\"']+)"),
    re.compile(r"(?i)curl\b[^|]*?(?:\s|%20)-u(?:\s|%20)+[\"']*[^:\s\"']+:([^\s\"']+)"),   # also URL-encoded
    re.compile(r"(?i)Bearer\s+([A-Za-z0-9._\-]{20,})"),
    re.compile(r"""[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@'"]+:([^@\s'"/]+)@"""),         # scheme://user:<pw>@host
    re.compile(r"(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"),  # a JWT, wherever it sits
    # prefixed API keys (kyc_…): a short prefix, then 24+ characters mixing cases and digits
    re.compile(r"(?<![A-Za-z])([a-z]{2,8}_(?=[A-Za-z0-9]*[A-Z])(?=[A-Za-z0-9]*[a-z])(?=[A-Za-z0-9]*\d)[A-Za-z0-9]{24,})\b"),
    re.compile(r"(?i)(?:[?&](?:sig|code)|\b(?:refresh_token|access_token))=([A-Za-z0-9%._\-]{16,})"),  # not `$sig=`
]
MASKED = re.compile(r"^\*+$")
# Values that are paths or programs, not secrets: `mkdir -p /var/x`, `runas /user:x cmd.exe`.
NOT_SECRET = re.compile(r"(?i)^(?:[/\\~.]|[a-z]:\\)|\.(?:exe|ps1|bat|cmd|sh|py|dll|txt|log|json)$"
                        r"|^[A-Za-z]+\([\w-]+\):?$"   # PowerShell log labels: ParameterBinding(Out-String):
                        r"|^[a-z][a-z0-9+.-]*://"        # URLs
                        r"|^[\[(]"                        # PowerShell types and groups: [Convert]::…, (Get-…
                        r"|^[0-9A-F]{40}$")               # certificate thumbprints


# A loop over candidate passwords (spraying): foreach($p in '<pw1>','<pw2>')
SPRAY = re.compile(r"""(?i)foreach\s*\(\s*\$(?:p|pw|pwd|pass|password)\w*\s+in\s+([^)]*)\)""")
QUOTED = re.compile(r"""['"]([^'"]+)['"]""")


def find(text):
    """Credential-looking values in text (masked placeholders skipped)."""
    out = set()
    if not text:
        return out
    for m in SPRAY.finditer(text):
        for q in QUOTED.finditer(m.group(1)):
            v = q.group(1)
            if len(v) >= 6 and not MASKED.match(v):
                out.add(v)
    for p in PATTERNS:
        for m in p.finditer(text):
            v = m.group(1).strip("\"'")
            if len(v) >= 6 and not MASKED.match(v) and not v.startswith("$") and not NOT_SECRET.search(v):
                out.add(v)
    return out


def mask(text):
    if not text:
        return text
    for v in sorted(find(text), key=len, reverse=True):
        text = text.replace(v, "****")
    return text
