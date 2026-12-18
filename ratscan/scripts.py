"""Static analysis of Python, JavaScript, PowerShell, Batch, Shell and VBScript.

Scanned scripts are decoded and inspected as text only. Python source is
parsed with ``ast`` and never imported, compiled or executed.
"""

from __future__ import annotations

import ast
import base64
import binascii
import re
from typing import Any

from ratscan.context import AnalysisContext
from ratscan.textscan import classify_string_value, scan_text_blob

SCRIPT_LABELS = {
    "python": "Python",
    "javascript": "JavaScript",
    "powershell": "PowerShell",
    "batch": "Batch",
    "shell": "Shell",
    "vbscript": "VBScript",
}

# ---------------------------------------------------------------------------
# Python AST analysis
# ---------------------------------------------------------------------------

PY_EXACT_CALLS: dict[str, list[str]] = {
    "os.system": ["script.exec_process"],
    "os.popen": ["script.exec_process"],
    "os.startfile": ["script.exec_process"],
    "os.execv": ["script.exec_process"],
    "os.execve": ["script.exec_process"],
    "os.execvp": ["script.exec_process"],
    "os.execl": ["script.exec_process"],
    "os.execlp": ["script.exec_process"],
    "os.spawnv": ["script.exec_process"],
    "os.spawnl": ["script.exec_process"],
    "subprocess.run": ["script.exec_process"],
    "subprocess.Popen": ["script.exec_process"],
    "subprocess.call": ["script.exec_process"],
    "subprocess.check_call": ["script.exec_process"],
    "subprocess.check_output": ["script.exec_process"],
    "subprocess.getoutput": ["script.exec_process"],
    "pty.spawn": ["script.exec_process"],
    "eval": ["script.eval_exec"],
    "exec": ["script.eval_exec"],
    "builtins.eval": ["script.eval_exec"],
    "builtins.exec": ["script.eval_exec"],
    "compile": ["script.dynamic_code"],
    "__import__": ["script.dynamic_code"],
    "importlib.import_module": ["script.dynamic_code"],
    "marshal.loads": ["script.dynamic_code"],
    "marshal.load": ["script.dynamic_code"],
    "pickle.loads": ["script.dynamic_code"],
    "pickle.load": ["script.dynamic_code"],
    "base64.b64decode": ["script.decode_blob"],
    "base64.urlsafe_b64decode": ["script.decode_blob"],
    "base64.b32decode": ["script.decode_blob"],
    "base64.b16decode": ["script.decode_blob"],
    "base64.decodebytes": ["script.decode_blob"],
    "codecs.decode": ["script.decode_blob"],
    "binascii.unhexlify": ["script.decode_blob"],
    "binascii.a2b_base64": ["script.decode_blob"],
    "binascii.a2b_hex": ["script.decode_blob"],
    "bytes.fromhex": ["script.decode_blob"],
    "zlib.decompress": ["script.decode_blob"],
    "gzip.decompress": ["script.decode_blob"],
    "lzma.decompress": ["script.decode_blob"],
    "bz2.decompress": ["script.decode_blob"],
    "socket.socket": ["script.network"],
    "socket.create_connection": ["script.network"],
    "socket.socketpair": ["script.network"],
    "urllib.request.urlopen": ["script.network"],
    "urllib.request.Request": ["script.network"],
    "urllib.request.build_opener": ["script.network"],
    "urllib.urlopen": ["script.network"],
    "http.client.HTTPConnection": ["script.network"],
    "http.client.HTTPSConnection": ["script.network"],
    "httplib.HTTPConnection": ["script.network"],
    "httplib.HTTPSConnection": ["script.network"],
    "requests.get": ["script.network"],
    "requests.post": ["script.network"],
    "requests.put": ["script.network"],
    "requests.patch": ["script.network"],
    "requests.delete": ["script.network"],
    "requests.request": ["script.network"],
    "requests.Session": ["script.network"],
    "httpx.get": ["script.network"],
    "httpx.post": ["script.network"],
    "httpx.Client": ["script.network"],
    "httpx.AsyncClient": ["script.network"],
    "aiohttp.ClientSession": ["script.network"],
    "ftplib.FTP": ["script.network"],
    "smtplib.SMTP": ["script.network"],
    "paramiko.SSHClient": ["script.network"],
    "telnetlib.Telnet": ["script.network"],
    "websocket.create_connection": ["script.network"],
    "websockets.connect": ["script.network"],
    "xmlrpc.client.ServerProxy": ["script.network"],
    "ctypes.CDLL": ["script.native_call"],
    "ctypes.WinDLL": ["script.native_call"],
    "ctypes.cdll": ["script.native_call"],
    "ctypes.windll": ["script.native_call"],
    "ctypes.oledll": ["script.native_call"],
    "ctypes.pythonapi": ["script.native_call"],
    "cffi.FFI": ["script.native_call"],
    "winreg.SetValueEx": ["script.registry_write"],
    "winreg.SetValue": ["script.registry_write"],
    "winreg.CreateKey": ["script.registry_write"],
    "winreg.CreateKeyEx": ["script.registry_write"],
    "_winreg.SetValueEx": ["script.registry_write"],
    "_winreg.SetValue": ["script.registry_write"],
    "os.listdir": ["script.file_enum"],
    "os.walk": ["script.file_enum"],
    "os.scandir": ["script.file_enum"],
    "glob.glob": ["script.file_enum"],
    "glob.iglob": ["script.file_enum"],
    "os.remove": ["script.file_write"],
    "os.unlink": ["script.file_write"],
    "os.rename": ["script.file_write"],
    "os.replace": ["script.file_write"],
    "shutil.rmtree": ["script.file_write"],
    "shutil.copy": ["script.file_write"],
    "shutil.copyfile": ["script.file_write"],
    "shutil.copy2": ["script.file_write"],
    "shutil.move": ["script.file_write"],
    "win32clipboard.OpenClipboard": ["script.clipboard"],
    "win32clipboard.GetClipboardData": ["script.clipboard"],
    "pyperclip.paste": ["script.clipboard"],
    "pyperclip.copy": ["script.clipboard"],
    "keyboard.on_press": ["script.input_capture"],
    "keyboard.on_release": ["script.input_capture"],
    "keyboard.Listener": ["script.input_capture"],
    "pynput.keyboard.Listener": ["script.input_capture"],
    "pynput.keyboard.Events": ["script.input_capture"],
    "PIL.ImageGrab.grab": ["script.screen_capture"],
    "mss.mss": ["script.screen_capture"],
    "pyautogui.screenshot": ["script.screen_capture"],
}
PY_SUFFIX_CALLS: dict[str, list[str]] = {
    "read_text": ["script.file_read"],
    "read_bytes": ["script.file_read"],
    "write_text": ["script.file_write"],
    "write_bytes": ["script.file_write"],
    "glob": ["script.file_enum"],
    "rglob": ["script.file_enum"],
    "iterdir": ["script.file_enum"],
    "read": ["script.file_read"],
}
PY_PREFIX_CALLS: list[tuple[str, str]] = [
    ("requests.", "script.network"),
    ("httpx.", "script.network"),
    ("urllib.", "script.network"),
    ("http.client.", "script.network"),
    ("socket.", "script.network"),
    ("aiohttp.", "script.network"),
    ("paramiko.", "script.network"),
    ("pynput.", "script.input_capture"),
    ("keyboard.", "script.input_capture"),
    ("win32clipboard.", "script.clipboard"),
    ("pyperclip.", "script.clipboard"),
    ("ctypes.", "script.native_call"),
    ("winreg.", "script.registry_write"),
    ("_winreg.", "script.registry_write"),
    ("subprocess.", "script.exec_process"),
]


def _dotted_name(node: ast.AST) -> str:
    parts: list[str] = []
    current: ast.AST | None = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return ".".join(reversed(parts))
    if isinstance(current, ast.Call):
        inner = _dotted_name(current.func)
        if inner:
            parts.append(inner)
            return ".".join(reversed(parts))
    return ""


def _resolve_python_name(dotted: str, aliases: dict[str, str]) -> str:
    if dotted in aliases:
        return aliases[dotted]
    parts = dotted.split(".")
    if parts and parts[0] in aliases:
        mapped = aliases[parts[0]]
        return ".".join([mapped, *parts[1:]])
    return dotted


def _literal_mode(call: ast.Call) -> str:
    if (
        len(call.args) >= 2
        and isinstance(call.args[1], ast.Constant)
        and isinstance(call.args[1].value, str)
    ):
        return call.args[1].value
    for keyword in call.keywords:
        if (
            keyword.arg == "mode"
            and isinstance(keyword.value, ast.Constant)
            and isinstance(keyword.value.value, str)
        ):
            return keyword.value.value
    return "r"


def _python_call_signals(call: ast.Call, dotted: str) -> list[str]:
    keys: list[str] = []
    if dotted in PY_EXACT_CALLS:
        keys.extend(PY_EXACT_CALLS[dotted])
    if dotted == "open":
        mode = _literal_mode(call)
        keys.append("script.file_write" if any(ch in mode for ch in "wax+") else "script.file_read")
    attr = ""
    if isinstance(call.func, ast.Attribute):
        attr = call.func.attr
    if attr in PY_SUFFIX_CALLS and dotted not in PY_EXACT_CALLS and not dotted.startswith("os."):
        for key in PY_SUFFIX_CALLS[attr]:
            if key not in keys:
                keys.append(key)
    for prefix, key in PY_PREFIX_CALLS:
        if dotted.startswith(prefix) and key not in keys:
            keys.append(key)
    return keys


def _analyze_python_ast(source: str, label: str, ctx: AnalysisContext) -> tuple[bool, list[str]]:
    try:
        tree = ast.parse(source, filename=label)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
        ctx.add_signal(
            "script.parse_error",
            type(exc).__name__,
            entry=label,
            source="script",
            detail=str(exc)[:240],
        )
        ctx.add_limitation(
            f"Python source could not be parsed ({type(exc).__name__}); pattern-based analysis was used."
        )
        ctx.mark_incomplete()
        return False, []
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0]
                )
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                local = alias.asname or alias.name
                aliases[local] = f"{module}.{alias.name}" if module else alias.name
    string_values: list[str] = []
    seen_strings: set[str] = set()
    max_strings = max(0, int(getattr(ctx.limits, "max_strings", 20_000)))
    for node in ast.walk(tree):
        ctx.check_deadline()
        if isinstance(node, ast.Call):
            raw = _dotted_name(node.func)
            if not raw:
                continue
            resolved = _resolve_python_name(raw, aliases)
            for key in _python_call_signals(node, resolved):
                ctx.add_signal(
                    key,
                    resolved,
                    entry=label,
                    source="script",
                    detail=f"Python call at line {node.lineno}: {resolved}",
                )
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if len(string_values) < max_strings and node.value not in seen_strings:
                seen_strings.add(node.value)
                string_values.append(node.value)
    return True, string_values


# ---------------------------------------------------------------------------
# Pattern-based analysis for other script languages
# ---------------------------------------------------------------------------

PatternSpec = tuple[str, str, str]  # (signal key, regex, description)

SCRIPT_PATTERNS: dict[str, list[PatternSpec]] = {
    "powershell": [
        (
            "script.encoded_command",
            r"(?i)(?:^|\s)[-/](?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}",
            "PowerShell encoded command parameter",
        ),
        (
            "script.decode_blob",
            r"(?i)frombase64string|\[convert\]::frombase64string|base64\s+-d",
            "PowerShell decodes base64 data",
        ),
        (
            "script.eval_exec",
            r"(?i)\b(?:invoke-expression|iex)\b",
            "PowerShell evaluates a dynamically built expression",
        ),
        (
            "script.download",
            r"(?i)downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|"
            r"invoke-restmethod|\birm\b|start-bitstransfer|net\.webclient|net\.WebClient|\bwebclient\b",
            "PowerShell downloads content",
        ),
        (
            "script.network",
            r"(?i)\bnew-object\s+(?:system\.)?net\.(?:webclient|sockets\.tcpclient|sockets\.socket)\b|"
            r"\binvoke-webrequest\b|\biwr\b|\binvoke-restmethod\b|\birm\b|\bstart-bitstransfer\b",
            "PowerShell performs network communication",
        ),
        (
            "script.reverse_shell",
            r"(?i)\bnew-object\s+(?:system\.)?net\.sockets\.tcpclient\b|"
            r"\[(?:system\.)?net\.sockets\.tcpclient\]|\.getstream\s*\(\s*\)",
            "PowerShell opens a raw TCP client stream (common in reverse shells)",
        ),
        (
            "script.exec_process",
            r"(?i)start-process|\b(?:cmd(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|"
            r"mshta(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?)\b",
            "PowerShell spawns a process or interpreter",
        ),
        (
            "script.dynamic_code",
            r"(?i)\[(?:system\.)?reflection\.assembly\]::load|reflection\.emit|\badd-type\b",
            "PowerShell loads or emits .NET code at runtime",
        ),
        (
            "script.hidden_execution",
            r"(?i)-windowstyle\s+hidden|\s-w\s+hidden\b|-nop\b|-noprofile\b|"
            r"executionpolicy\s+(?:bypass|unrestricted)|\s-ep\s+bypass\b",
            "PowerShell hides its window or bypasses execution policy",
        ),
        (
            "script.persistence",
            r"(?i)register-scheduledtask|new-itemproperty[^\n]{0,80}\brun\b|"
            r"schtasks(?:\.exe)?\b|currentversion\\run\b",
            "PowerShell installs a persistence mechanism",
        ),
        (
            "script.account_change",
            r"(?i)\bnet\s+(?:user|localgroup)\b|new-localuser\b|add-localgroupmember\b",
            "PowerShell changes local accounts or groups",
        ),
    ],
    "javascript": [
        (
            "script.exec_process",
            r"(?i)require\s*\(\s*['\"](?:child_process|node:child_process)['\"]\s*\)|"
            r"\b(?:execSync|execFileSync|spawnSync|execFile)\s*\(|\b(?:exec|spawn)\s*\(\s*['\"`]",
            "JavaScript executes an external process",
        ),
        (
            "script.eval_exec",
            r"(?i)\beval\s*\(|new\s+Function\s*\(|\bFunction\s*\(\s*['\"]",
            "JavaScript evaluates dynamic code",
        ),
        (
            "script.decode_blob",
            r"(?i)Buffer\.from\s*\([^)]{0,100}['\"](?:base64|hex)['\"]|\batob\s*\(",
            "JavaScript decodes base64/hex data",
        ),
        (
            "script.network",
            r"(?i)require\s*\(\s*['\"](?:node:)?(?:http|https|net|tls|dgram)['\"]\s*\)|"
            r"\bXMLHttpRequest\b|\bWebSocket\b|\bnet\.connect\s*\(|\bhttps?\.(?:get|request)\s*\(|"
            r"\bfetch\s*\(|\baxios\.",
            "JavaScript performs network communication",
        ),
        (
            "script.file_read",
            r"(?i)\bfs\.(?:readFileSync|readFile|createReadStream)\b",
            "JavaScript reads files",
        ),
        (
            "script.file_write",
            r"(?i)\bfs\.(?:writeFileSync|writeFile|appendFileSync|appendFile|unlinkSync|rmSync|renameSync|copyFileSync)\b",
            "JavaScript writes or deletes files",
        ),
        (
            "script.file_enum",
            r"(?i)\bfs\.(?:readdirSync|readdir)\b|\bos\.homedir\s*\(",
            "JavaScript enumerates files or the home directory",
        ),
        (
            "script.download_pipe_execute",
            r"(?i)\b(?:curl|wget)\b[^\n;]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|"
            r"\b(?:curl|wget)\b[^\n;]{0,200}\|\s*(?:python[23]?|perl|ruby|node)\b|"
            r"\biwr\b[^\n;]{0,200}\|\s*(?:iex|invoke-expression)\b",
            "JavaScript downloads content and pipes it into an interpreter",
        ),
        (
            "script.obfuscation",
            r"(?i)eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k|"
            r"String\.fromCharCode\s*\(\s*(?:\d+\s*,\s*){15,}|(?:\\x[0-9a-fA-F]{2}){10,}",
            "JavaScript uses obfuscation techniques",
        ),
        (
            "script.clipboard",
            r"(?i)navigator\.clipboard|clipboard\.readText|clipboard\.writeText",
            "JavaScript accesses the clipboard",
        ),
    ],
    "batch": [
        (
            "script.encoded_command",
            r"(?i)powershell(?:\.exe)?[^\n]{0,120}\s-(?:e|en|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}",
            "Batch file launches an encoded PowerShell command",
        ),
        (
            "script.download",
            r"(?i)\bcertutil(?:\.exe)?\s+-urlcache\b|\bbitsadmin(?:\.exe)?\s+/transfer\b|"
            r"\bcurl(?:\.exe)?\s|\bwget(?:\.exe)?\s",
            "Batch file downloads content with a system tool",
        ),
        (
            "script.exec_process",
            r"(?i)\b(?:start\s+|wscript(?:\.exe)?\b|cscript(?:\.exe)?\b|mshta(?:\.exe)?\b|"
            r"rundll32(?:\.exe)?\b|regsvr32(?:\.exe)?\b|certutil(?:\.exe)?\b|bitsadmin(?:\.exe)?\b|"
            r"powershell(?:\.exe)?\b)",
            "Batch file launches another interpreter or binary",
        ),
        (
            "script.persistence",
            r"(?i)\breg(?:\.exe)?\s+add\b[^\n]{0,200}\\(?:run|runonce)\b|"
            r"schtasks(?:\.exe)?\s+/create\b|copy\s+[^\n]{0,120}\bstartup\b",
            "Batch file installs a persistence mechanism",
        ),
        (
            "script.account_change",
            r"(?i)\bnet\s+(?:user|localgroup)\b",
            "Batch file changes local accounts or groups",
        ),
        (
            "script.defense_evasion",
            r"(?i)\bvssadmin\s+delete\s+shadows\b|\bwevtutil\s+cl\b|\bbcdedit\b|\btaskkill\s+/f\b",
            "Batch file tampers with system recovery, logs or processes",
        ),
    ],
    "shell": [
        (
            "script.download_pipe_execute",
            r"(?i)\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|"
            r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:python[23]?|perl|ruby|node)\b",
            "Shell script downloads content and pipes it directly into an interpreter",
        ),
        (
            "script.reverse_shell",
            r"(?i)\bnc\s+-[a-z]*e\b|\bncat\s+[^\n]{0,60}-[a-z]*e\b|/dev/tcp/|/dev/udp/|"
            r"\bbash\s+-i\s*>&|\bsocat\s+exec:|\bmkfifo\s+/tmp/",
            "Shell reverse-shell pattern",
        ),
        (
            "script.decode_blob",
            r"(?i)\bbase64\s+(?:-d|--decode|-D)\b|\bopenssl\s+(?:enc|base64)\s+-d\b|\bxxd\s+-r\b",
            "Shell script decodes embedded data",
        ),
        (
            "script.eval_exec",
            r"(?i)\beval\s+[\"'$]",
            "Shell script evaluates a dynamically built command",
        ),
        (
            "script.persistence",
            r"(?i)\bcrontab\b|/etc/(?:cron|systemd|rc\.local|init\.d)|\.bashrc|\.profile|"
            r"/Library/LaunchAgents|\.config/autostart|systemctl\s+(?:enable|--user)\b",
            "Shell script modifies autostart locations",
        ),
        (
            "script.network",
            r"(?i)\b(?:curl|wget|ssh|scp|socat|telnet)\b",
            "Shell script uses network tools",
        ),
        (
            "script.exec_process",
            r"(?i)\b(?:bash|sh|python[23]?|perl|ruby|node)\s+-[ce]\b|\bchmod\s+\+x\b",
            "Shell script launches a command or makes a file executable",
        ),
        (
            "script.obfuscation",
            r"(?i)\$\{?IFS\}?|\beval\s+.*\$\(|(?:\\x[0-9a-fA-F]{2}){5,}",
            "Shell script uses obfuscation techniques",
        ),
    ],
    "vbscript": [
        (
            "script.exec_process",
            r"(?i)wscript\.shell|shell\.application|\.run\s|\.exec\s",
            "VBScript creates a shell or launches a process",
        ),
        (
            "script.network",
            r"(?i)msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest|internetexplorer\.application",
            "VBScript performs network requests",
        ),
        (
            "script.download",
            r"(?i)msxml2\.(?:server)?xmlhttp|winhttp\.winhttprequest|internetexplorer\.application",
            "VBScript downloads content over HTTP",
        ),
        (
            "script.decode_blob",
            r"(?i)frombase64string|\bbase64\b",
            "VBScript decodes data",
        ),
        (
            "script.file_write",
            r"(?i)adodb\.stream|scripting\.filesystemobject",
            "VBScript uses file-system or stream objects",
        ),
        (
            "script.obfuscation",
            r"(?i)(?:chr\s*\(\s*\d+\s*\)\s*&\s*){5,}chr\s*\(|\bexecute(?:global)?\s*\(",
            "VBScript builds or runs code dynamically",
        ),
    ],
}

_COMPILED_PATTERNS: dict[str, list[tuple[str, re.Pattern[str], str]]] = {
    language: [(key, re.compile(pattern), description) for key, pattern, description in specs]
    for language, specs in SCRIPT_PATTERNS.items()
}


def decode_script_text(data: bytes) -> tuple[str, bool]:
    """Decode script bytes; returns (text, used_fallback_encoding)."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16"), False
        except UnicodeDecodeError:
            pass
    try:
        return data.decode("utf-8-sig"), False
    except UnicodeDecodeError:
        return data.decode("latin-1"), True


def analyze_script(language: str, data: bytes, label: str, ctx: AnalysisContext) -> dict[str, Any]:
    """Analyze a script file or archive member."""
    ctx.add_analyzer("script")
    ctx.add_capability(
        f"Static {SCRIPT_LABELS.get(language, language)} script inspection (no execution)"
    )
    limits = ctx.limits
    text_truncated = len(data) > limits.max_text_scan_bytes
    scan_bytes = data[: limits.max_text_scan_bytes]
    if text_truncated:
        ctx.add_limitation(
            f"Script is larger than the text scan limit ({limits.max_text_scan_bytes} bytes); only the prefix was inspected."
        )
        ctx.mark_incomplete()
    text, fallback = decode_script_text(scan_bytes)
    if fallback:
        ctx.add_limitation("Script is not valid UTF-8; it was decoded as Latin-1 for inspection.")
    ctx.mark_deep()

    string_values: list[str] | None = None
    parsed = None
    if language == "python":
        parsed, string_values = _analyze_python_ast(text, label, ctx)
        if parsed:
            ctx.add_capability("Python AST analysis")
    patterns = _COMPILED_PATTERNS.get(language, [])
    decoded_encoded_command = False
    for key, pattern, description in patterns:
        ctx.check_deadline()
        seen: set[str] = set()
        for match in pattern.finditer(text):
            snippet = " ".join(match.group(0).split())[:160]
            if key == "script.encoded_command" and not decoded_encoded_command:
                decoded_encoded_command = True
                payload_text = _decode_encoded_command(snippet)
                if payload_text:
                    ctx.add_capability("PowerShell encoded-command payload decoding")
                    ctx.add_signal(
                        "script.decode_blob",
                        "Encoded command payload was Base64-decoded for inspection",
                        entry=label,
                        source="script",
                        detail="PowerShell encoded command decoded from Base64",
                    )
                    analyze_powershell_command_text(payload_text, label, ctx)
            if snippet in seen:
                continue
            seen.add(snippet)
            line = text.count("\n", 0, match.start()) + 1
            ctx.add_signal(
                key,
                snippet,
                entry=label,
                source="script",
                detail=f"{SCRIPT_LABELS.get(language, language)} line {line}: {description}",
            )
            if len(seen) >= 5:
                break
    scan_text_blob(text, label, ctx, "script")

    if string_values is not None:
        for value in string_values[: limits.max_strings]:
            ctx.check_deadline()
            classify_string_value(value, label, ctx, "script")
    elif not parsed and string_values is None:
        # For pattern-based languages, string literals are covered by scan_text_blob;
        # also feed quoted strings through the per-string classifier.
        for index, match in enumerate(re.finditer(r"\"([^\"\n]{4,400})\"|'([^'\n]{4,400})'", text)):
            if index >= limits.max_strings:
                break
            literal = match.group(1) or match.group(2) or ""
            if literal:
                classify_string_value(literal, label, ctx, "script")
    return {
        "language": language,
        "characters_scanned": len(text),
        "parsed_with_ast": bool(parsed),
        "truncated": text_truncated,
    }


def _decode_encoded_command(snippet: str) -> str:
    match = re.search(r"[A-Za-z0-9+/=]{20,}", snippet)
    if not match:
        return ""
    blob = match.group(0)
    blob += "=" * ((-len(blob)) % 4)
    try:
        raw = base64.b64decode(blob, validate=False)
    except (binascii.Error, ValueError):
        return ""
    if len(raw) > 64 * 1024:
        raw = raw[: 64 * 1024]
    for encoding in ("utf-8", "utf-16-le"):
        try:
            decoded = raw.decode(encoding)
        except UnicodeDecodeError:
            continue
        printable = sum(1 for ch in decoded[:200] if ch.isprintable() or ch in "\r\n\t")
        if decoded and printable >= max(1, min(len(decoded), 200) * 0.85):
            return decoded
    return ""


def analyze_powershell_command_text(text: str, label: str, ctx: AnalysisContext) -> None:
    """Inspect a decoded PowerShell command line (from Base64 or -enc)."""
    if not text:
        return
    patterns = _COMPILED_PATTERNS.get("powershell", [])
    for key, pattern, description in patterns:
        for match in pattern.finditer(text):
            ctx.add_signal(
                key,
                " ".join(match.group(0).split())[:160],
                entry=label,
                source="script",
                detail=f"Decoded PowerShell payload: {description}",
            )
    scan_text_blob(text, label, ctx, "script")
