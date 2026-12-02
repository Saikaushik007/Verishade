"""Detect common evidence formats from signatures, with optional libmagic fallback."""

from pathlib import Path
import zipfile
from io import BytesIO


def detect_mime(content: bytes, filename: str = "") -> str:
    suffix = Path(filename).suffix.lower()
    if content.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if content.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if content.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if content.startswith(b"RIFF") and content[8:12] == b"WEBP":
        return "image/webp"
    if content.lstrip().startswith(b"%PDF-"):
        return "application/pdf"
    if zipfile.is_zipfile(BytesIO(content)):
        try:
            with zipfile.ZipFile(BytesIO(content)) as archive:
                names = set(archive.namelist())
            if "[Content_Types].xml" in names and "word/document.xml" in names:
                return "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        except (OSError, zipfile.BadZipFile):
            pass
    if len(content) >= 12 and content[4:8] == b"ftyp":
        brand = content[8:12]
        if brand in {b"qt  ", b"moov"} or suffix == ".mov":
            return "video/quicktime"
        if suffix in {".m4a", ".mp4"}:
            return "audio/mp4" if suffix == ".m4a" else "video/mp4"
        return "video/mp4"
    if content.startswith(b"\x1aE\xdf\xa3"):
        return "video/webm"
    if content.startswith(b"RIFF") and content[8:12] == b"WAVE":
        return "audio/wav"
    if content.startswith(b"ID3") or (len(content) > 1 and content[0] == 0xFF and content[1] & 0xE0 == 0xE0):
        return "audio/mpeg"

    try:
        import magic
        return magic.from_buffer(content, mime=True)
    except (ImportError, OSError, AttributeError):
        return "application/octet-stream"
