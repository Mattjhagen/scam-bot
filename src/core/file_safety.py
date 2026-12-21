"""File upload safety: extension allowlist, magic-byte signature validation and safe names.

Uploaded content is never executed, never rendered as HTML/SVG and is stored outside
the web root under a content-hash name (see evidence/vault.py).
"""

import os
import re
from typing import Optional

MAX_FILENAME_LEN = 120
_SAFE_EXT_RE = re.compile(r"^\.[a-z0-9]{1,10}$")

# Extensions accepted as evidence uploads.
ALLOWED_EXTENSIONS = {
    ".pdf", ".png", ".jpg", ".jpeg", ".gif", ".webp",
    ".txt", ".csv", ".json", ".eml",
    ".mp3", ".wav", ".ogg", ".m4a",
    ".mp4", ".webm",
}

# Explicitly refused (documents, scripts, executables, archives, active content).
BLOCKED_EXTENSIONS = {
    ".exe", ".dll", ".bat", ".cmd", ".com", ".scr", ".msi", ".ps1", ".vbs", ".vbe", ".hta",
    ".js", ".mjs", ".cjs", ".jar", ".sh", ".bash", ".zsh", ".py", ".pyc", ".php", ".phtml",
    ".jsp", ".asp", ".aspx", ".cgi", ".pl", ".rb", ".lnk", ".reg", ".elf", ".bin", ".so",
    ".html", ".htm", ".xhtml", ".xht", ".svg", ".svgz", ".xml", ".xsl", ".xslt",
    ".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".iso", ".img",
    ".docm", ".xlsm", ".pptm", ".rtf",
}

# Extension -> (expected MIME type, kind)
EXT_MEDIA = {
    ".pdf": ("application/pdf", "pdf"),
    ".png": ("image/png", "png"),
    ".jpg": ("image/jpeg", "jpeg"), ".jpeg": ("image/jpeg", "jpeg"),
    ".gif": ("image/gif", "gif"),
    ".webp": ("image/webp", "webp"),
    ".txt": ("text/plain", "text"), ".csv": ("text/csv", "text"), ".json": ("application/json", "text"),
    ".eml": ("message/rfc822", "text"),
    ".mp3": ("audio/mpeg", "mp3"),
    ".wav": ("audio/wav", "wav"),
    ".ogg": ("audio/ogg", "ogg"),
    ".m4a": ("audio/mp4", "mp4"), ".mp4": ("video/mp4", "mp4"),
    ".webm": ("video/webm", "webm"),
}

MAGIC_MIME = {
    "pdf": "application/pdf", "png": "image/png", "jpeg": "image/jpeg", "gif": "image/gif",
    "webp": "image/webp", "mp3": "audio/mpeg", "wav": "audio/wav", "ogg": "audio/ogg",
    "mp4": "audio/mp4", "webm": "video/webm",
}

# Executable / script signatures that are never accepted, whatever the extension says.
_EXEC_MAGIC = (
    b"MZ", b"\x7fELF", b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe", b"#!", b"\xd0\xcf\x11\xe0",  # shebang, OLE (docm/xlsm)
)

_ACTIVE_TEXT_PREFIXES = ("<!doctype html", "<html", "<svg", "<?xml", "<script", "<!entity", "<iframe", "<object", "<embed", "<body", "<head")


class UnsafeFileError(ValueError):
    """Raised when an uploaded file fails extension, signature or content checks."""


def safe_extension(filename: Optional[str]) -> str:
    ext = os.path.splitext(os.path.basename(filename or ""))[1].lower()
    return ext if _SAFE_EXT_RE.match(ext or "") else ""


def sanitize_filename(filename: Optional[str], default_ext: str = "") -> str:
    """Return a harmless base name (no path, no control chars, short, safe extension)."""
    base = os.path.basename((filename or "").replace("\\", "/"))
    base = re.sub(r"[\x00-\x1f\x7f]", "", base).strip().strip(".")
    ext = safe_extension(base) or (default_ext if _SAFE_EXT_RE.match(default_ext or "") else "")
    stem = os.path.splitext(base)[0] if base else ""
    stem = re.sub(r"[^A-Za-z0-9._ -]", "_", stem).strip(" ._")[:MAX_FILENAME_LEN - len(ext)]
    if not stem:
        stem = "upload"
    return stem + ext


def _sniff_kind(data: bytes) -> str:
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return "wav"
    if data.startswith(b"ID3") or (len(data) >= 2 and data[0] == 0xFF and data[1] in (0xFB, 0xF3, 0xF2, 0xFA)):
        return "mp3"
    if data.startswith(b"OggS"):
        return "ogg"
    if len(data) >= 8 and data[4:8] == b"ftyp":
        return "mp4"
    if data.startswith(b"\x1a\x45\xdf\xa3"):
        return "webm"
    return "unknown"


def _is_dangerous_magic(data: bytes) -> bool:
    if any(data.startswith(sig) for sig in _EXEC_MAGIC):
        return True
    # PDF must start with %PDF- (already checked for pdf). MZ/ELF handled above.
    return False


def validate_upload(filename: Optional[str], data: bytes, declared_type: Optional[str] = None) -> dict:
    """Validate an evidence upload. Returns {safe_name, ext, media_type, kind}. Raises UnsafeFileError."""
    if not data:
        raise UnsafeFileError("Empty file")
    ext = safe_extension(filename)
    if not ext:
        raise UnsafeFileError("File must have a supported extension")
    if ext in BLOCKED_EXTENSIONS:
        raise UnsafeFileError("This file type is not accepted as evidence upload")
    if ext not in ALLOWED_EXTENSIONS:
        raise UnsafeFileError("This file type is not on the evidence upload allowlist")
    if _is_dangerous_magic(data):
        raise UnsafeFileError("File signature is executable or script content")
    expected_mime, expected_kind = EXT_MEDIA[ext]
    sniffed = _sniff_kind(data)
    if expected_kind == "text":
        if b"\x00" in data[:4096]:
            raise UnsafeFileError("Text file contains binary data")
        try:
            text = data[:65536].decode("utf-8")
        except UnicodeDecodeError:
            raise UnsafeFileError("Text file is not valid UTF-8")
        stripped = text.lstrip("\ufeff \t\r\n").lower()
        if stripped.startswith(_ACTIVE_TEXT_PREFIXES) or "<script" in stripped[:4096]:
            raise UnsafeFileError("HTML, SVG, XML or script content is not accepted")
        for bad in ("<svg", "<!doctype html", "<html", "<?xml"):
            if bad in stripped[:4096]:
                raise UnsafeFileError("HTML, SVG, XML or script content is not accepted")
        kind = "text"
        media = expected_mime
    else:
        if sniffed != expected_kind:
            raise UnsafeFileError("File content does not match its extension")
        kind = sniffed
        media = MAGIC_MIME.get(sniffed, expected_mime)
    safe_name = sanitize_filename(filename, default_ext=ext)
    return {"safe_name": safe_name, "ext": ext, "media_type": media, "kind": kind}


def safe_content_type_for_path(path: Optional[str]) -> str:
    """Pick a media type from our own allowlist, never from client input."""
    ext = safe_extension(path or "")
    return EXT_MEDIA.get(ext, ("application/octet-stream", "bin"))[0]


def safe_extension_for_content_type(content_type: Optional[str], data: bytes) -> tuple[str, str]:
    """Choose storage extension and response MIME from magic bytes first, then content type."""
    kind = _sniff_kind(data or b"")
    if kind in MAGIC_MIME:
        ext_map = {"jpeg": ".jpg", "mp4": ".m4a"}
        return ext_map.get(kind, "." + kind), MAGIC_MIME[kind]
    short = (content_type or "").split(";")[0].strip().lower()
    for ext, (mime, k) in EXT_MEDIA.items():
        if k != "text" and mime == short:
            return ext, mime
    if short == "image/jpeg":
        return ".jpg", "image/jpeg"
    return ".bin", "application/octet-stream"
