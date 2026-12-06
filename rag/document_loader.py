from io import BytesIO
from pathlib import Path

from docx import Document
from pypdf import PdfReader


MAX_FILE_SIZE = 10 * 1024 * 1024

SUPPORTED_EXTENSIONS = {".txt", ".pdf", ".docx"}


class DocumentLoadError(ValueError):
    """Raised when an uploaded document cannot be safely processed."""


def extract_text(filename: str, content: bytes) -> str:
    """Extract text from a supported document without executing its content."""

    extension = Path(filename).suffix.lower()

    if extension not in SUPPORTED_EXTENSIONS:
        raise DocumentLoadError("Unsupported file type.")

    if not content:
        raise DocumentLoadError("The uploaded file is empty.")

    if len(content) > MAX_FILE_SIZE:
        raise DocumentLoadError("File exceeds the 10 MB size limit.")

    try:
        if extension == ".txt":
            text = content.decode("utf-8-sig")

        elif extension == ".pdf":
            reader = PdfReader(BytesIO(content))

            if reader.is_encrypted:
                raise DocumentLoadError(
                    "Password-protected PDFs are not supported."
                )

            text = "\n".join(
                page.extract_text() or ""
                for page in reader.pages
            )

        else:
            document = Document(BytesIO(content))
            paragraphs = [
                paragraph.text
                for paragraph in document.paragraphs
                if paragraph.text.strip()
            ]

            table_text = [
                " | ".join(
                    cell.text.strip()
                    for cell in row.cells
                )
                for table in document.tables
                for row in table.rows
            ]

            text = "\n".join(paragraphs + table_text)

    except DocumentLoadError:
        raise

    except Exception as exc:
        raise DocumentLoadError(
            "The document could not be read."
        ) from exc

    text = text.strip()

    if not text:
        raise DocumentLoadError(
            "No extractable text was found in the document."
        )

    return text
