# NEXLOG Architecture

## 1. High-Level Design
NEXLOG follows a modular Flask Blueprint architecture separating HTTP routing (`routes/`), domain processing (`modules/`), and presentation (`templates/` + `static/`).

## 2. Database-Free Processing Pipeline
1. Client uploads files via `multipart/form-data`.
2. `modules/security.py` validates file extensions, enforces size limits, sanitizes filenames, and rejects binary payloads for text formats.
3. Files are decoded in memory (`io.BytesIO`) without writing to permanent disk storage.
4. Parsed results are stored temporarily in `EphemeralSessionStore` keyed by an HTTP-only signed cookie `nexlog_sid`, subject to TTL eviction (`SESSION_TTL_SECONDS`) and LRU cap (`MAX_SESSIONS_IN_MEMORY`).

## 3. Security Controls
- Extension allowlisting (`ALLOWED_SEARCH_EXTENSIONS`, `ALLOWED_LOG_EXTENSIONS`)
- `MAX_CONTENT_LENGTH` request cap (413 handling)
- ReDoS-safe regex compilation (`validate_regex` guarding nested quantifiers, quantified alternations, and `{m,n}` backtracking)
- In-memory sliding-window rate limiting with stale-key pruning (`InMemoryRateLimiter`)
- Spreadsheet formula injection neutralization (`=`, `+`, `-`, `@`, `\t`, `\r`) in CSV exports
- Security response headers (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store`)
