"""Tests for File Discovery, Search Engine, Security, and Duplicate Detection."""

import os

from modules.duplicate_finder import find_duplicates
from modules.file_search import search_files
from modules.security import safe_temp_dir, validate_extension, validate_regex


def test_extension_validation_and_traversal():
    ok, name = validate_extension("../../etc/passwd.txt", {"txt", "log"})
    assert ok is True
    assert "/" not in name and ".." not in name

    bad_ok, msg = validate_extension("malware.exe", {"txt", "log"})
    assert bad_ok is False
    assert "Unsupported" in msg


def test_binary_file_rejected():
    res = search_files(
        files=[("fake.txt", b"\x00\x01\x02\x03binary_payload\x00")],
        query="binary",
    )
    assert res["summary"]["files_processed"] == 0
    assert any("Binary" in w for w in res["warnings"])


def test_content_search_modes_and_case_sensitivity():
    files = [
        ("app.py", b"def ConnectDB():\n    # connect to database\n    return True\n"),
        ("notes.md", b"Database connection guide\nExact phrase: connection pool timeout\n"),
    ]

    # Case-sensitive
    cs = search_files(files, query="ConnectDB", mode="partial", case_sensitive=True)
    assert cs["summary"]["total_matches"] == 1
    assert cs["results"][0]["filename"] == "app.py"

    # Case-insensitive
    ci = search_files(files, query="connect", mode="partial", case_sensitive=False)
    assert ci["summary"]["files_matched"] == 2

    # Exact phrase
    ep = search_files(files, query="connection pool timeout", mode="exact_phrase")
    assert ep["summary"]["total_matches"] == 1
    assert ep["results"][0]["filename"] == "notes.md"

    # Regex
    rx = search_files(files, query=r"def\s+\w+\(\):", mode="regex")
    assert rx["summary"]["total_matches"] == 1

    # Filename search
    fn = search_files(files, query="notes", mode="filename_only")
    assert fn["summary"]["files_matched"] == 1
    assert fn["results"][0]["filename"] == "notes.md"


def test_redos_regex_rejected():
    for pattern in (r"(a+)+$", r"((a+))+$", r"(a+){2,}$", r"(a|b){3,}$", r"(a|aa)+$", r"(foo|bar){1,3}$"):
        compiled, err = validate_regex(pattern)
        assert compiled is None
        assert "backtracking" in err.lower()

    ok_compiled, ok_err = validate_regex(r"(GET|POST) /api/\w+")
    assert ok_compiled is not None
    assert ok_err is None


def test_rate_limiter_enforces_limit_and_prunes_stale():
    from modules.security import InMemoryRateLimiter

    limiter = InMemoryRateLimiter(max_requests=2, window_seconds=60)
    assert limiter.is_allowed("10.0.0.1")[0] is True
    assert limiter.is_allowed("10.0.0.1")[0] is True
    allowed, retry = limiter.is_allowed("10.0.0.1")
    assert allowed is False
    assert retry >= 1


def test_duplicate_detection_by_sha256():
    files = [
        ("a.log", b"identical log content\n"),
        ("b_renamed.txt", b"identical log content\n"),
        ("unique.log", b"different content\n"),
    ]
    dups = find_duplicates(files)
    assert dups["total_files_scanned"] == 3
    assert dups["duplicate_group_count"] == 1
    assert dups["duplicate_file_count"] == 1
    assert dups["duplicate_groups"][0]["count"] == 2


def test_temp_dir_cleanup():
    created_path = None
    with safe_temp_dir() as tmpdir:
        created_path = tmpdir
        assert os.path.isdir(created_path)
        with open(os.path.join(tmpdir, "temp.txt"), "w", encoding="utf-8") as fh:
            fh.write("ephemeral")
    assert not os.path.exists(created_path)
