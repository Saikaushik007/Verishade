import exifread
from pypdf import PdfReader
from io import BytesIO
import typing
from app.services.file_type_detector import detect_mime

class MetadataExtractor:
    @staticmethod
    def extract(file_content: bytes, filename: str) -> dict:
        mime_type = detect_mime(file_content, filename)
        metadata = {
            "mime_type": mime_type,
            "filename": filename,
            "size": len(file_content)
        }

        if mime_type.startswith("image/"):
            metadata.update(MetadataExtractor._extract_image_metadata(file_content))
        elif mime_type == "application/pdf":
            metadata.update(MetadataExtractor._extract_pdf_metadata(file_content))
            
        return metadata

    @staticmethod
    def _extract_image_metadata(content: bytes) -> dict:
        try:
            tags = exifread.process_file(BytesIO(content))
            # Convert tags to string to ensure JSON serializable
            return {"exif": {k: str(v) for k, v in tags.items() if k not in ['JPEGThumbnail', 'TIFFThumbnail', 'Filename', 'EXIF MakerNote']}}
        except Exception as e:
            return {"exif_error": str(e)}

    @staticmethod
    def _extract_pdf_metadata(content: bytes) -> dict:
        try:
            reader = PdfReader(BytesIO(content))
            info = reader.metadata
            return {"pdf_metadata": {k: str(v) for k, v in info.items()} if info else {}}
        except Exception as e:
            return {"pdf_error": str(e)}

metadata_extractor = MetadataExtractor()
