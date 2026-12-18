"""Static analysis of Java classes and Minecraft JAR structure."""

from __future__ import annotations

from typing import Any

from ratscan.context import AnalysisContext, ClassFormatError
from ratscan.java import obfuscation
from ratscan.java.classfile import JavaClass, MethodInfo, MethodRef, parse_class
from ratscan.java.metadata import analyze_metadata
from ratscan.textscan import classify_string_value

# Owner / method-name patterns mapped to capability signal keys.
_EXEC_OWNERS = {"java/lang/Runtime", "java/lang/ProcessBuilder", "java/lang/ProcessImpl"}
_NETWORK_OWNERS = {
    "java/net/URL",
    "java/net/URLConnection",
    "java/net/HttpURLConnection",
    "java/net/Socket",
    "java/net/DatagramSocket",
    "java/net/InetAddress",
    "java/net/InetSocketAddress",
    "java/net/URLClassLoader",
    "java/net/http/HttpClient",
    "java/net/http/HttpRequest",
    "java/net/http/HttpResponse",
    "java/nio/channels/SocketChannel",
    "java/nio/channels/ServerSocketChannel",
    "java/net/ServerSocket",
}
_NETWORK_METHODS = {
    "openConnection",
    "openStream",
    "getInputStream",
    "getOutputStream",
    "connect",
    "send",
    "sendAsync",
    "getByName",
    "getAllByName",
    "createConnection",
    "open",
    "startHandshake",
}
_CLIPBOARD_OWNERS = {
    "java/awt/Toolkit",
    "java/awt/datatransfer/Clipboard",
    "sun/awt/datatransfer/Clipboard",
}
_CLIPBOARD_METHODS = {"getSystemClipboard", "getData", "getAvailableDataFlavors", "getReader"}
_FILE_OWNERS = {
    "java/nio/file/Files",
    "java/io/File",
    "java/nio/file/Path",
    "java/nio/file/Paths",
    "java/io/FileInputStream",
    "java/io/FileReader",
    "java/io/FileOutputStream",
    "java/io/FileWriter",
    "java/io/RandomAccessFile",
    "java/io/BufferedReader",
    "java/io/PrintWriter",
    "java/io/ObjectInputStream",
    "java/io/ObjectOutputStream",
    "java/nio/file/FileVisitor",
    "java/nio/file/SimpleFileVisitor",
}
_FILE_READ_METHODS = {
    "readAllBytes",
    "readAllLines",
    "readString",
    "lines",
    "newBufferedReader",
    "newInputStream",
    "readSymbolicLink",
    "read",
    "readLine",
    "<init>",
}
_FILE_WRITE_METHODS = {
    "write",
    "writeString",
    "writeAllBytes",
    "newOutputStream",
    "newBufferedWriter",
    "createFile",
    "createTempFile",
    "createTempDirectory",
    "copy",
    "move",
    "delete",
    "deleteIfExists",
    "writeBytes",
    "writeObject",
}
_FILE_ENUM_METHODS = {
    "listFiles",
    "list",
    "walk",
    "walkFileTree",
    "find",
    "listRoots",
    "glob",
    "newDirectoryStream",
}
_DECOMPRESS_OWNERS = {
    "java/util/zip/GZIPInputStream",
    "java/util/zip/InflaterInputStream",
    "java/util/zip/ZipInputStream",
    "java/util/zip/ZipFile",
    "java/util/jar/JarFile",
}
_CODEC_DECODE_OWNERS = {
    "java/util/Base64$Decoder",
    "java/util/Base64",
    "org/apache/commons/codec/binary/Base64",
    "javax/xml/bind/DatatypeConverter",
}


def _classify_call(ref: MethodRef) -> list[str]:
    owner = ref.owner
    name = ref.name
    keys: list[str] = []

    def add(key: str) -> None:
        if key not in keys:
            keys.append(key)

    if (owner in _EXEC_OWNERS and name in ("exec", "start")) or (
        owner == "java/lang/Runtime" and name == "exec"
    ):
        add("java.exec_process")
    if name in ("defineClass", "defineHiddenClass") or (
        "ClassLoader" in owner and name in ("defineClass", "loadClass", "findClass", "findLibrary")
    ):
        if name in ("defineClass", "defineHiddenClass"):
            add("java.dynamic_define_class")
            add("java.class_loading")
        elif name in ("loadClass", "findClass"):
            add("java.class_loading")
    if owner == "java/lang/Class" and name == "forName":
        add("java.class_loading")
    if owner in ("java/lang/reflect/Method", "java/lang/reflect/Constructor") and name in (
        "invoke",
        "newInstance",
    ):
        add("java.reflection")
    if owner == "java/lang/reflect/Proxy" and name == "newProxyInstance":
        add("java.reflection")
    if owner == "java/lang/Class" and name in (
        "getMethod",
        "getDeclaredMethod",
        "getDeclaredMethods",
        "getMethods",
    ):
        add("java.reflection")
    if owner.startswith("javax/script") and name in (
        "eval",
        "getEngineByName",
        "getEngineByExtension",
        "getEngineByMimeType",
    ):
        add("java.script_eval")
    if (owner in _NETWORK_OWNERS and name in _NETWORK_METHODS | {"<init>"}) and not (
        owner == "java/net/URL" and name == "<init>"
    ):
        add("java.network")
    if owner == "java/net/URLClassLoader" and name == "<init>":
        add("java.url_classloader")
    if owner in _CLIPBOARD_OWNERS and name in _CLIPBOARD_METHODS:
        add("java.clipboard")
    if owner == "java/awt/Robot" and name == "<init>":
        add("java.robot")
    if owner in _FILE_OWNERS:
        if name in _FILE_ENUM_METHODS:
            add("java.file_enum")
        elif name in _FILE_WRITE_METHODS and not (
            owner in ("java/io/FileInputStream", "java/io/FileReader") and name == "<init>"
        ):
            add("java.file_write")
        elif name in _FILE_READ_METHODS:
            if (
                owner
                in (
                    "java/io/FileOutputStream",
                    "java/io/FileWriter",
                    "java/io/ObjectOutputStream",
                    "java/io/PrintWriter",
                )
                and name == "<init>"
            ):
                add("java.file_write")
            elif not (owner == "java/io/File" and name == "<init>"):
                add("java.file_read")
    if owner == "org/apache/commons/io/FileUtils":
        lowered = name.lower()
        if "read" in lowered or "tostring" in lowered or "tobytearray" in lowered:
            add("java.file_read")
        if "copy" in lowered or "move" in lowered or "write" in lowered:
            add("java.file_write")
        if "copytourl" in lowered or "copyinputstreamtofile" in lowered:
            add("java.network")
    if owner == "org/apache/commons/io/IOUtils" and name in ("copy", "toString", "toByteArray"):
        add("java.file_read")
    if owner in _CODEC_DECODE_OWNERS and "decode" in name.lower():
        add("java.base64_decode")
    if owner == "javax/crypto/Cipher" and name in ("doFinal", "update"):
        add("java.crypto")
    if owner in _DECOMPRESS_OWNERS and name == "<init>":
        add("java.decompress")
    if (owner in ("java/lang/System", "java/lang/Runtime") and name in ("load", "loadLibrary")) or (
        owner.startswith("com/sun/jna/") and name in ("loadLibrary", "register")
    ):
        add("java.native_load")
    if owner == "java/io/ObjectInputStream" and name in ("<init>", "readObject", "readUnshared"):
        add("java.deserialization")
    if owner in ("javax/naming/InitialContext", "javax/naming/Context") and name == "lookup":
        add("java.jndi")
    if owner.startswith(("sun/misc/Unsafe", "jdk/internal/misc/Unsafe")):
        add("java.unsafe")
    if (
        owner
        in ("org/bukkit/Bukkit", "org/bukkit/Server", "org/bukkit/command/ConsoleCommandSender")
        and name == "dispatchCommand"
    ):
        add("java.bukkit_dispatch")
    if owner == "java/lang/System" and name in ("getenv", "getProperties", "getProperty"):
        add("java.env_access")
    if owner == "java/util/prefs/Preferences" and name in ("put", "flush"):
        add("java.prefs_write")
    if owner == "java/util/zip/ZipOutputStream" and name == "putNextEntry":
        add("java.archive_write")
    return keys


_CLINIT_INTERESTING = {
    "java.exec_process",
    "java.network",
    "java.dynamic_define_class",
    "java.native_load",
    "java.base64_decode",
    "java.file_read",
    "java.file_write",
    "java.reflection",
    "java.class_loading",
}


def _method_label(method: MethodInfo) -> str:
    return f"{method.name}{method.descriptor}"[:200]


def ingest_class(cls: JavaClass, entry: str, ctx: AnalysisContext) -> None:
    """Emit signals for one parsed class."""
    used_strings: set[str] = set()
    for method in cls.methods:
        ctx.check_deadline()
        method_label = _method_label(method)
        if method.is_native:
            ctx.add_signal(
                "java.native_method",
                f"{cls.name}.{method.name}",
                entry=entry,
                class_name=cls.name,
                method=method_label,
                source="java",
                detail="Native method declaration",
            )
        method_keys: set[str] = set()
        for ref in method.method_calls:
            for key in _classify_call(ref):
                method_keys.add(key)
                ctx.add_signal(
                    key,
                    ref.dotted(),
                    entry=entry,
                    class_name=cls.name,
                    method=method_label,
                    source="java",
                    detail=f"Call to {ref.owner}.{ref.name}{ref.descriptor}",
                )
        if method.is_static_initializer:
            for key in sorted(method_keys & _CLINIT_INTERESTING):
                ctx.add_signal(
                    "java.suspicious_clinit",
                    key,
                    entry=entry,
                    class_name=cls.name,
                    method=method_label,
                    source="java",
                    detail=f"Static initializer performs {key}",
                )
        for value in method.strings:
            used_strings.add(value)
            classify_string_value(
                value,
                entry,
                ctx,
                "java",
                class_name=cls.name,
                method=method_label,
            )
    for value in cls.string_constants:
        if value in used_strings:
            continue
        classify_string_value(value, entry, ctx, "java", class_name=cls.name)
    for field_info in cls.fields:
        if field_info.constant is not None and field_info.constant not in used_strings:
            classify_string_value(
                field_info.constant, entry, ctx, "java", class_name=cls.name, method=field_info.name
            )


def ingest_class_bytes(data: bytes, entry: str, archive_label: str, ctx: AnalysisContext) -> None:
    """Parse and analyze one class file, respecting configured limits."""
    limits = ctx.limits
    if ctx.java.class_files_seen >= limits.max_class_files:
        ctx.add_limitation(
            f"Class file limit ({limits.max_class_files}) reached; additional classes were not analyzed."
        )
        ctx.add_signal(
            "archive.resource_limit",
            "class_file_limit",
            entry=entry,
            source="java",
            detail="Exceeded maximum number of class files analyzed",
        )
        ctx.raise_coverage("partial")
        return
    ctx.java.class_files_seen += 1
    if len(data) > limits.max_class_size:
        ctx.java.class_parse_failures.append((entry, "class file exceeds size limit"))
        ctx.add_limitation(f"Skipped oversized class file: {entry}")
        ctx.raise_coverage("partial")
        return
    try:
        parsed = parse_class(data, label=entry, max_size=limits.max_class_size)
    except ClassFormatError as exc:
        ctx.java.class_parse_failures.append((entry, str(exc)[:200]))
        ctx.add_signal(
            "java.malformed_class",
            entry,
            entry=entry,
            source="java",
            detail=str(exc)[:240],
        )
        ctx.raise_coverage("partial")
        return
    if parsed.warnings:
        ctx.add_limitation(f"Bytecode issues in {entry}: {parsed.warnings[0][:120]}")
        ctx.raise_coverage("partial")
    ctx.java.classes.append((archive_label, parsed))
    ingest_class(parsed, entry, ctx)


def finalize(ctx: AnalysisContext, *, metadata_only: bool = False) -> None:
    """Run metadata and obfuscation analysis after archive traversal."""
    has_classes = bool(ctx.java.classes)
    has_metadata = bool(ctx.java.metadata_files)
    if not has_classes and not has_metadata and not metadata_only:
        return
    if has_classes:
        ctx.add_analyzer("java")
        ctx.add_capability(
            "Java class-file parsing (constant pool, methods, bytecode API calls, strings)"
        )
        ctx.raise_coverage("full" if not ctx.java.class_parse_failures else "partial")
    run_metadata = has_metadata or metadata_only or (has_classes and bool(ctx.java.archive_entries))
    if run_metadata:
        try:
            summary = analyze_metadata(ctx)
        except Exception as exc:  # noqa: BLE001 - malformed metadata must never crash a scan
            ctx.add_limitation(
                f"Minecraft metadata analysis failed: {type(exc).__name__}: {exc}"[:240]
            )
            ctx.raise_coverage("partial")
            summary = {
                "detected": bool(ctx.java.metadata_files),
                "platforms": [],
                "mods": [],
                "plugins": [],
                "metadata_files": [],
                "issues": [],
            }
        if has_classes or has_metadata:
            ctx.add_analyzer("minecraft")
        ctx.metadata["minecraft"] = summary
        if not has_classes:
            ctx.raise_coverage("basic")
    if has_classes:
        assessment = obfuscation.assess(ctx)
        mc = ctx.metadata.setdefault("minecraft", {})
        mc["obfuscation"] = assessment
        if assessment["level"] in ("moderate", "heavy"):
            ctx.add_capability("Obfuscation assessment")
    if ctx.java.class_parse_failures:
        sample = "; ".join(f"{entry}: {msg}" for entry, msg in ctx.java.class_parse_failures[:3])
        ctx.add_limitation(
            f"{len(ctx.java.class_parse_failures)} Java class file(s) could not be parsed ({sample})."
        )
    if has_classes:
        ctx.add_limitation(
            "Java analysis is static. Code loaded dynamically at runtime or decrypted with keys not present in the file is not observed."
        )
    stats: dict[str, Any] = {
        "classes": len(ctx.java.classes),
        "metadata_files": len(ctx.java.metadata_files),
        "parse_failures": len(ctx.java.class_parse_failures),
    }
    if ctx.metadata.get("minecraft"):
        ctx.metadata["minecraft"]["stats"] = stats
    else:
        ctx.metadata["java"] = stats
