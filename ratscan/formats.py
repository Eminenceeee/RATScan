"""File format identification using magic bytes and file names."""

from __future__ import annotations

from dataclasses import dataclass

ZIP_MAGICS = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08", b"PK\x06\x06")

SCRIPT_EXTENSIONS: dict[str, str] = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ps1": "powershell",
    ".psm1": "powershell",
    ".psd1": "powershell",
    ".bat": "batch",
    ".cmd": "batch",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ksh": "shell",
    ".vbs": "vbscript",
    ".vbe": "vbscript",
    ".wsf": "vbscript",
}

TEXT_EXTENSIONS = {
    ".txt",
    ".md",
    ".json",
    ".xml",
    ".yml",
    ".yaml",
    ".toml",
    ".properties",
    ".cfg",
    ".ini",
    ".conf",
    ".log",
    ".csv",
    ".tsv",
    ".html",
    ".htm",
    ".css",
    ".java",
    ".kt",
    ".kts",
    ".gradle",
    ".groovy",
    ".c",
    ".h",
    ".cpp",
    ".hpp",
    ".cs",
    ".rs",
    ".go",
    ".rb",
    ".php",
    ".sql",
    ".env",
    ".mcmeta",
    ".accesswidener",
    ".accesswidener?",
    ".rst",
    ".tex",
}

ARCHIVE_EXTENSIONS = {
    ".jar",
    ".zip",
    ".war",
    ".ear",
    ".mcpack",
    ".mcaddon",
    ".mcworld",
    ".xpi",
    ".apk",
    ".whl",
    ".egg",
}

WINDOWS_EXTENSIONS = {".exe", ".dll", ".sys", ".ocx", ".scr", ".cpl", ".efi", ".mui", ".com"}


@dataclass(frozen=True)
class FileType:
    """Describes a detected file format."""

    code: str
    description: str
    family: str  # archive | java | windows | script | text | archive_unsupported | binary
    script_language: str = ""

    @property
    def is_archive(self) -> bool:
        return self.code in ("jar", "zip")

    @property
    def is_script(self) -> bool:
        return self.family == "script"


def _suffix(name: str) -> str:
    lower = name.lower()
    idx = lower.rfind(".")
    if idx <= 0:
        return ""
    return lower[idx:]


def looks_like_text(header: bytes) -> bool:
    """Heuristic: no NUL bytes (except UTF-16 BOM) and mostly printable."""
    if not header:
        return False
    if header.startswith((b"\xff\xfe", b"\xfe\xff")):
        return True
    if b"\x00" in header:
        return False
    sample = header[:512]
    printable = sum(1 for byte in sample if byte in (9, 10, 13) or 32 <= byte < 127)
    return printable / len(sample) >= 0.85


def detect_file_type(header: bytes, name: str) -> FileType:
    """Identify a file from its first bytes and its name."""
    suffix = _suffix(name)
    head = header[:64]

    if head.startswith(ZIP_MAGICS):
        if suffix == ".jar" or name.lower().endswith(".jar"):
            return FileType("jar", "JAR archive (Java / Minecraft mod or plugin)", "archive")
        return FileType("zip", "ZIP archive", "archive")

    if head.startswith(b"\xca\xfe\xba\xbe"):
        return FileType("java_class", "Java class file", "java")

    if head.startswith(b"MZ"):
        return FileType("pe", "Windows PE executable", "windows")

    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        if suffix == ".msi":
            return FileType("msi", "Windows Installer package (MSI)", "windows")
        return FileType("ole", "OLE compound document", "windows")

    if head.startswith(b"\x7fELF"):
        return FileType("elf", "ELF executable or library", "binary")

    if head.startswith(b"\x1f\x8b"):
        return FileType("gzip", "GZIP compressed data", "archive_unsupported")

    if head.startswith(b"BZh"):
        return FileType("bzip2", "BZIP2 compressed data", "archive_unsupported")

    if head.startswith(b"\xfd7zXZ\x00"):
        return FileType("xz", "XZ compressed data", "archive_unsupported")

    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return FileType("7z", "7-Zip archive", "archive_unsupported")

    if head.startswith(b"Rar!\x1a\x07"):
        return FileType("rar", "RAR archive", "archive_unsupported")

    if suffix in SCRIPT_EXTENSIONS:
        language = SCRIPT_EXTENSIONS[suffix]
        return FileType(language, f"{_script_label(language)} script", "script", language)

    if head.startswith(b"#!"):
        language = _shebang_language(header[:256])
        if language:
            return FileType(
                language, f"{_script_label(language)} script (shebang)", "script", language
            )
        return FileType("shell", "Script (shebang)", "script", "shell")

    if suffix in ARCHIVE_EXTENSIONS:
        return FileType("unknown", f"Unknown file with archive extension {suffix}", "binary")

    if suffix in WINDOWS_EXTENSIONS:
        return FileType("unknown", f"Unknown file with executable extension {suffix}", "binary")

    if suffix == ".class":
        return FileType("unknown", "Unknown file with .class extension", "binary")

    if suffix in TEXT_EXTENSIONS:
        return FileType("text", "Text file", "text")

    if suffix in (".json", ".toml", ".properties"):
        return FileType("text", "Text file", "text")

    if looks_like_text(head):
        return FileType("text", "Plain text file", "text")

    return FileType("unknown", "Unknown binary file", "binary")


def _shebang_language(line: bytes) -> str:
    text = line.decode("utf-8", errors="ignore").lower()
    if "python" in text:
        return "python"
    if "node" in text or "deno" in text or "bun" in text:
        return "javascript"
    if "pwsh" in text or "powershell" in text:
        return "powershell"
    if any(shell in text for shell in ("/sh", "bash", "zsh", "ksh", "dash")):
        return "shell"
    return ""


def _script_label(language: str) -> str:
    return {
        "python": "Python",
        "javascript": "JavaScript",
        "powershell": "PowerShell",
        "batch": "Batch",
        "shell": "Shell",
        "vbscript": "VBScript",
    }.get(language, language.title())


def identify_format(header: bytes, suffix: str) -> str:
    """Backward-compatible descriptive format identification (v0.1 API)."""
    if header.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "ZIP archive (possibly JAR)"
    if header.startswith(b"MZ"):
        return "Windows PE/DOS executable"
    if header.startswith(b"\x7fELF"):
        return "ELF executable"
    if header.startswith(b"\xca\xfe\xba\xbe"):
        return "Java class file"
    if header.startswith(b"\x1f\x8b"):
        return "GZIP compressed data"
    if header.startswith(b"#!"):
        return "Script"
    lower = suffix.lower()
    if lower in {".jar", ".zip", ".mcpack", ".mcaddon"}:
        return "Archive extension (unverified)"
    if lower in {".exe", ".dll", ".sys"}:
        return "Windows executable extension (unverified)"
    return "Unknown"
