"""SHA-256 based duplicate file detection for NEXLOG."""

from collections import defaultdict
import hashlib
from typing import Any, Dict, List, Tuple

from modules.security import get_extension, sanitize_filename


def find_duplicates(files: List[Tuple[str, bytes]]) -> Dict[str, Any]:
    """
    Group uploaded files by their SHA-256 content hash.

    Does not rely on filename matching; identical content with different
    filenames is grouped together.
    """
    hash_groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    for raw_name, raw_bytes in files:
        cleaned_name = sanitize_filename(raw_name) or "unnamed_file"
        sha256 = hashlib.sha256(raw_bytes).hexdigest()
        hash_groups[sha256].append({
            "filename": cleaned_name,
            "extension": get_extension(cleaned_name),
            "size_bytes": len(raw_bytes),
            "sha256": sha256,
        })

    duplicate_groups = []
    unique_files = []
    total_duplicate_files = 0
    wasted_bytes = 0

    for sha256, items in hash_groups.items():
        if len(items) > 1:
            size_bytes = items[0]["size_bytes"]
            duplicate_groups.append({
                "sha256": sha256,
                "count": len(items),
                "size_bytes": size_bytes,
                "wasted_bytes": size_bytes * (len(items) - 1),
                "files": items,
            })
            total_duplicate_files += len(items) - 1
            wasted_bytes += size_bytes * (len(items) - 1)
        else:
            unique_files.append(items[0])

    duplicate_groups.sort(key=lambda g: (g["count"], g["size_bytes"]), reverse=True)

    return {
        "total_files_scanned": len(files),
        "unique_hashes": len(hash_groups),
        "duplicate_group_count": len(duplicate_groups),
        "duplicate_file_count": total_duplicate_files,
        "wasted_bytes": wasted_bytes,
        "duplicate_groups": duplicate_groups,
        "unique_files": unique_files,
    }
