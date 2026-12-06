from io import BytesIO

import pytest
from docx import Document

from rag.document_loader import (
    DocumentLoadError,
    MAX_FILE_SIZE,
    extract_text,
)


def test_extracts_txt():
    content = b"TaintGate document upload test."

    result = extract_text("notes.txt", content)

    assert result == "TaintGate document upload test."


def test_extracts_utf8_bom_txt():
    content = b"\xef\xbb\xbfHello TaintGate"

    assert extract_text("notes.txt", content) == "Hello TaintGate"


def test_extracts_docx():
    buffer = BytesIO()
    document = Document()
    document.add_paragraph("TaintGate DOCX test.")
    document.save(buffer)

    result = extract_text("notes.docx", buffer.getvalue())

    assert "TaintGate DOCX test." in result


def test_rejects_unsupported_extension():
    with pytest.raises(DocumentLoadError, match="Unsupported"):
        extract_text("script.exe", b"content")


def test_rejects_empty_file():
    with pytest.raises(DocumentLoadError, match="empty"):
        extract_text("empty.txt", b"")


def test_rejects_oversized_file():
    content = b"a" * (MAX_FILE_SIZE + 1)

    with pytest.raises(DocumentLoadError, match="10 MB"):
        extract_text("large.txt", content)


def test_rejects_invalid_utf8():
    with pytest.raises(DocumentLoadError, match="could not be read"):
        extract_text("invalid.txt", b"\xff\xfe\xff")


def test_rejects_malformed_pdf():
    with pytest.raises(DocumentLoadError, match="could not be read"):
        extract_text("broken.pdf", b"not a valid PDF")


def test_rejects_image_only_or_empty_pdf():
    from pypdf import PdfWriter

    buffer = BytesIO()
    writer = PdfWriter()
    writer.add_blank_page(width=100, height=100)
    writer.write(buffer)

    with pytest.raises(DocumentLoadError, match="No extractable text"):
        extract_text("blank.pdf", buffer.getvalue())
