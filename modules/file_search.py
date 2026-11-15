"""Intelligent File Discovery, Text Extraction, and Search Engine for NEXLOG."""

import io
import re
from typing import Any, Dict, List, Optional, Tuple

from modules.security import (
    decode_text_safely,
    get_extension,
    sanitize_filename,
    validate_extension,
    validate_regex,
)


def extract_text_from_file(
    filename: str,
    raw_bytes: bytes,
    allowed_extensions: set,
    max_file_size: int,
) -> Tuple[Optional[str], Optional[Dict[str, Any]], Optional[str]]:
    """
    Validate and extract searchable text from an uploaded file in memory.

    Returns (text, metadata_dict, error_message).
    """
    ok, cleaned_name = validate_extension(filename, allowed_extensions)
    if not ok:
        return None, None, cleaned_name

    size_bytes = len(raw_bytes)
    if size_bytes > max_file_size:
        max_mb = max_file_size / (1024 * 1024)
        return None, None, f"File '{cleaned_name}' exceeds the {max_mb:.1f} MB per-file limit."

    ext = get_extension(cleaned_name)
    metadata = {
        "filename": cleaned_name,
        "extension": ext,
        "size_bytes": size_bytes,
    }

    if ext == "pdf":
        try:
            from pypdf import PdfReader

            reader = PdfReader(io.BytesIO(raw_bytes))
            pages = [page.extract_text() or "" for page in reader.pages]
            text = "\n".join(pages)
            metadata["page_count"] = len(reader.pages)
            if not text.strip():
                return None, metadata, f"PDF '{cleaned_name}' contains no extractable text (possibly scanned images)."
            return text, metadata, None
        except Exception as exc:
            return None, metadata, f"Failed to extract text from PDF '{cleaned_name}': {exc}"

    if ext == "docx":
        try:
            from docx import Document

            doc = Document(io.BytesIO(raw_bytes))
            paragraphs = [p.text for p in doc.paragraphs if p.text]
            for table in doc.tables:
                for row in table.rows:
                    row_text = " | ".join(cell.text.strip() for cell in row.cells if cell.text.strip())
                    if row_text:
                        paragraphs.append(row_text)
            text = "\n".join(paragraphs)
            if not text.strip():
                return None, metadata, f"DOCX '{cleaned_name}' contains no extractable text."
            return text, metadata, None
        except Exception as exc:
            return None, metadata, f"Failed to extract text from DOCX '{cleaned_name}': {exc}"

    text, err = decode_text_safely(raw_bytes)
    if err:
        return None, metadata, f"{cleaned_name}: {err}"

    lines = text.splitlines()
    metadata["line_count"] = len(lines)
    return text, metadata, None


def _build_search_pattern(
    query: str,
    mode: str,
    case_sensitive: bool,
    max_regex_length: int = 200,
) -> Tuple[Optional[re.Pattern], Optional[str]]:
    """Compile a search regex for keyword, exact_phrase, multi_keyword, partial, or regex modes."""
    flags = 0 if case_sensitive else re.IGNORECASE
    cleaned_query = (query or "").strip()

    if mode == "filename_only":
        return None, None

    if not cleaned_query:
        return None, "Search query cannot be empty for content search."

    if mode == "regex":
        return validate_regex(cleaned_query, max_length=max_regex_length, flags=flags)

    if mode == "exact_phrase":
        return re.compile(re.escape(cleaned_query), flags), None

    if mode == "multi_keyword":
        tokens = [t for t in re.split(r"[\s,]+", cleaned_query) if t]
        if not tokens:
            return None, "Provide at least one keyword."
        pattern_str = "|".join(re.escape(t) for t in tokens)
        return re.compile(pattern_str, flags), None

    if mode == "whole_word":
        return re.compile(r"\b" + re.escape(cleaned_query) + r"\b", flags), None

    # Default: partial / substring keyword search
    return re.compile(re.escape(cleaned_query), flags), None


def search_files(
    files: List[Tuple[str, bytes]],
    query: str = "",
    mode: str = "partial",
    case_sensitive: bool = False,
    extension_filter: Optional[str] = None,
    filename_filter: Optional[str] = None,
    min_size: Optional[int] = None,
    max_size: Optional[int] = None,
    context_lines: int = 2,
    allowed_extensions: Optional[set] = None,
    max_file_size: int = 10 * 1024 * 1024,
    max_matches_per_file: int = 500,
    max_regex_length: int = 200,
) -> Dict[str, Any]:
    """
    Search across multiple uploaded files with filtering, highlighting spans, and context lines.
    """
    if allowed_extensions is None:
        allowed_extensions = {"txt", "log", "csv", "json", "xml", "py", "js", "html", "css", "md", "pdf", "docx"}

    pattern, pattern_err = _build_search_pattern(query, mode, case_sensitive, max_regex_length)
    if pattern_err:
        return {"error": pattern_err, "results": [], "warnings": [], "summary": {}}

    ext_filters = (
        {e.strip().lower().lstrip(".") for e in extension_filter.split(",") if e.strip()}
        if extension_filter
        else set()
    )
    fn_filter = (filename_filter or "").strip()

    results: List[Dict[str, Any]] = []
    warnings: List[str] = []
    processed_count = 0
    matched_files = 0
    total_matches = 0
    extensions_seen: Dict[str, int] = {}

    for raw_name, raw_bytes in files:
        cleaned_name = sanitize_filename(raw_name)
        if not cleaned_name:
            warnings.append("Skipped file with invalid filename.")
            continue

        ext = get_extension(cleaned_name)
        size_bytes = len(raw_bytes)

        if ext_filters and ext not in ext_filters:
            continue
        if fn_filter:
            haystack = cleaned_name if case_sensitive else cleaned_name.lower()
            needle = fn_filter if case_sensitive else fn_filter.lower()
            if needle not in haystack:
                continue
        if min_size is not None and size_bytes < min_size:
            continue
        if max_size is not None and size_bytes > max_size:
            continue

        text, metadata, err = extract_text_from_file(
            cleaned_name, raw_bytes, allowed_extensions, max_file_size
        )
        if err:
            warnings.append(err)
            continue

        processed_count += 1
        extensions_seen[ext] = extensions_seen.get(ext, 0) + 1

        if mode == "filename_only":
            q = (query or "").strip()
            haystack = cleaned_name if case_sensitive else cleaned_name.lower()
            needle = q if case_sensitive else q.lower()
            if not q or needle in haystack:
                matched_files += 1
                total_matches += 1
                results.append({
                    "filename": cleaned_name,
                    "extension": ext,
                    "size_bytes": size_bytes,
                    "metadata": metadata,
                    "match_count": 1,
                    "matches": [{
                        "line_number": 0,
                        "line_content": f"Filename match: {cleaned_name}",
                        "highlights": [],
                        "context_before": [],
                        "context_after": [],
                    }],
                })
            continue

        lines = text.splitlines()
        file_matches: List[Dict[str, Any]] = []
        ctx = max(0, min(int(context_lines), 10))

        for idx, line in enumerate(lines):
            if len(file_matches) >= max_matches_per_file:
                warnings.append(
                    f"'{cleaned_name}' reached the {max_matches_per_file} match display cap."
                )
                break
            found = list(pattern.finditer(line))
            if not found:
                continue
            spans = [{"start": m.start(), "end": m.end(), "text": m.group(0)} for m in found]
            before = [
                {"line_number": i + 1, "content": lines[i]}
                for i in range(max(0, idx - ctx), idx)
            ]
            after = [
                {"line_number": i + 1, "content": lines[i]}
                for i in range(idx + 1, min(len(lines), idx + 1 + ctx))
            ]
            file_matches.append({
                "line_number": idx + 1,
                "line_content": line,
                "highlights": spans,
                "context_before": before,
                "context_after": after,
            })

        if file_matches:
            matched_files += 1
            total_matches += len(file_matches)
            results.append({
                "filename": cleaned_name,
                "extension": ext,
                "size_bytes": size_bytes,
                "metadata": metadata,
                "match_count": len(file_matches),
                "matches": file_matches,
            })

    return {
        "results": results,
        "warnings": warnings,
        "summary": {
            "files_processed": processed_count,
            "files_matched": matched_files,
            "total_matches": total_matches,
            "extensions_seen": extensions_seen,
            "query": query,
            "mode": mode,
            "case_sensitive": case_sensitive,
        },
    }
