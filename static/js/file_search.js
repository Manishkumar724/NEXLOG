/* File Discovery, Search & SHA-256 Duplicate Finder */

document.addEventListener("DOMContentLoaded", () => {
  const dropzone = document.getElementById("fileDropzone");
  const fileInput = document.getElementById("fileInput");
  const pillsContainer = document.getElementById("selectedFilePills");
  let selectedFiles = [];

  function renderPills() {
    pillsContainer.innerHTML = "";
    selectedFiles.forEach((f) => {
      const pill = document.createElement("span");
      pill.className = "file-pill";
      pill.textContent = `${f.name} (${formatBytes(f.size)})`;
      pillsContainer.appendChild(pill);
    });
  }

  dropzone.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("dragover"); });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    selectedFiles = Array.from(e.dataTransfer.files);
    renderPills();
  });
  fileInput.addEventListener("change", () => {
    selectedFiles = Array.from(fileInput.files);
    renderPills();
  });

  // Tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const target = btn.dataset.tab;
      document.getElementById("searchTab").style.display = target === "searchTab" ? "block" : "none";
      document.getElementById("duplicateTab").style.display = target === "duplicateTab" ? "block" : "none";
    });
  });

  // Search
  document.getElementById("runSearchBtn").addEventListener("click", async () => {
    if (!selectedFiles.length) {
      showToast("Please select or drop at least one file first.", "error");
      return;
    }
    const fd = new FormData();
    selectedFiles.forEach((f) => fd.append("files", f));
    fd.append("query", document.getElementById("searchQuery").value);
    fd.append("mode", document.getElementById("searchMode").value);
    fd.append("case_sensitive", document.getElementById("caseSensitiveChk").checked);
    fd.append("extension_filter", document.getElementById("extFilter").value);
    fd.append("filename_filter", document.getElementById("fnFilter").value);
    fd.append("min_size", document.getElementById("minSizeFilter").value);
    fd.append("max_size", document.getElementById("maxSizeFilter").value);

    const btn = document.getElementById("runSearchBtn");
    btn.disabled = true;
    try {
      const res = await fetch("/api/files/search", { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || "Search failed.", "error");
        return;
      }
      renderSearchResults(data);
      showToast(`Found ${data.summary.total_matches} match(es) across ${data.summary.files_matched} file(s).`, "success");
    } catch (err) {
      showToast("Network error while searching files.", "error");
    } finally {
      btn.disabled = false;
    }
  });

  // Duplicates
  document.getElementById("runDuplicateBtn").addEventListener("click", async () => {
    if (!selectedFiles.length) {
      showToast("Please select or drop files to scan for duplicates.", "error");
      return;
    }
    const fd = new FormData();
    selectedFiles.forEach((f) => fd.append("files", f));
    const btn = document.getElementById("runDuplicateBtn");
    btn.disabled = true;
    try {
      const res = await fetch("/api/files/duplicates", { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || "Duplicate scan failed.", "error");
        return;
      }
      renderDuplicateResults(data);
      showToast(`Scanned ${data.total_files_scanned} file(s).`, "success");
    } catch (err) {
      showToast("Network error during duplicate scan.", "error");
    } finally {
      btn.disabled = false;
    }
  });

  // Export Search CSV with friendly empty-state toast
  const exportCsvBtn = document.getElementById("exportSearchCsvBtn");
  if (exportCsvBtn) {
    exportCsvBtn.addEventListener("click", async (e) => {
      e.preventDefault();
      try {
        const res = await fetch(exportCsvBtn.getAttribute("href"));
        if (!res.ok) {
          const err = await res.json().catch(() => ({ error: "No file search results available." }));
          showToast(err.error || "Export failed.", "error");
          return;
        }
        const disp = res.headers.get("Content-Disposition") || "";
        const match = disp.match(/filename="([^"]+)"/);
        const filename = match ? match[1] : "nexlog_file_search.csv";
        const blob = await res.blob();
        const link = document.createElement("a");
        link.href = URL.createObjectURL(blob);
        link.download = filename;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(link.href);
        showToast(`Downloaded ${filename}`, "success");
      } catch (err) {
        showToast("Network error during CSV export.", "error");
      }
    });
  }
});

function highlightText(line, spans) {
  if (!spans || !spans.length) return escapeHtml(line);
  let out = "";
  let cursor = 0;
  spans.forEach((s) => {
    if (s.start > cursor) out += escapeHtml(line.slice(cursor, s.start));
    out += `<mark class="highlight-mark">${escapeHtml(line.slice(s.start, s.end))}</mark>`;
    cursor = s.end;
  });
  if (cursor < line.length) out += escapeHtml(line.slice(cursor));
  return out;
}

function renderSearchResults(data) {
  const warnBox = document.getElementById("searchWarnings");
  warnBox.innerHTML = (data.warnings || [])
    .map((w) => `<div class="insight-item type-warning"><div class="insight-msg">${escapeHtml(w)}</div></div>`)
    .join("");

  const area = document.getElementById("searchResultsArea");
  if (!data.results || !data.results.length) {
    area.innerHTML = `<div class="card"><div class="empty-state">No matches found for "${escapeHtml(data.summary.query)}".</div></div>`;
    return;
  }

  let html = `<div class="card"><div class="card-header"><h2 class="card-title">Search Results (${data.summary.total_matches} matches in ${data.summary.files_matched} files)</h2></div>`;
  data.results.forEach((fileRes) => {
    html += `<div style="margin-bottom:18px;border:1px solid var(--border-subtle);border-radius:10px;padding:14px;background:var(--bg-secondary);">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;">
        <div><strong>${escapeHtml(fileRes.filename)}</strong> <span class="badge badge-INFO">.${escapeHtml(fileRes.extension)}</span> <span class="card-subtitle">${formatBytes(fileRes.size_bytes)}</span></div>
        <span class="badge badge-WARNING">${fileRes.match_count} match(es)</span>
      </div>`;
    fileRes.matches.forEach((m, idx) => {
      const ctxId = `ctx_${escapeHtml(fileRes.filename).replace(/[^a-zA-Z0-9]/g, "_")}_${idx}`;
      const hasCtx = (m.context_before && m.context_before.length) || (m.context_after && m.context_after.length);
      html += `<div style="padding:8px 0;border-top:1px solid var(--border-subtle);">
        <div style="display:flex;justify-content:space-between;gap:12px;align-items:flex-start;">
          <div class="mono"><span style="color:var(--accent-cyan);">L${m.line_number}:</span> ${highlightText(m.line_content, m.highlights)}</div>
          ${hasCtx ? `<button type="button" class="btn btn-secondary btn-sm" onclick="document.getElementById('${ctxId}').style.display = document.getElementById('${ctxId}').style.display === 'none' ? 'block' : 'none'">Context</button>` : ""}
        </div>`;
      if (hasCtx) {
        html += `<div id="${ctxId}" class="context-box" style="display:none;">`;
        (m.context_before || []).forEach((c) => { html += `<div style="color:var(--text-muted);">L${c.line_number}: ${escapeHtml(c.content)}</div>`; });
        html += `<div style="color:#fff;font-weight:600;">L${m.line_number}: ${escapeHtml(m.line_content)}</div>`;
        (m.context_after || []).forEach((c) => { html += `<div style="color:var(--text-muted);">L${c.line_number}: ${escapeHtml(c.content)}</div>`; });
        html += `</div>`;
      }
      html += `</div>`;
    });
    html += `</div>`;
  });
  html += `</div>`;
  area.innerHTML = html;
}

function renderDuplicateResults(data) {
  const area = document.getElementById("duplicateResultsArea");
  let html = `<div class="card"><div class="card-header"><h2 class="card-title">SHA-256 Duplicate Detection (${data.duplicate_group_count} duplicate group(s))</h2><span class="card-subtitle">Wasted space: ${formatBytes(data.wasted_bytes)}</span></div>`;
  if (!data.duplicate_groups.length) {
    html += `<div class="empty-state">All ${data.total_files_scanned} scanned files have unique SHA-256 hashes.</div>`;
  } else {
    data.duplicate_groups.forEach((grp) => {
      html += `<div style="padding:12px;border:1px solid var(--border-subtle);border-radius:9px;margin-bottom:10px;background:var(--bg-secondary);">
        <div style="display:flex;justify-content:space-between;margin-bottom:6px;">
          <span class="mono" style="color:var(--accent-cyan);">SHA-256: ${grp.sha256.slice(0, 20)}...</span>
          <span class="badge badge-ERROR">${grp.count} identical copies (${formatBytes(grp.size_bytes)} each)</span>
        </div>
        <div class="file-pill-list">${grp.files.map((f) => `<span class="file-pill">${escapeHtml(f.filename)}</span>`).join("")}</div>
      </div>`;
    });
  }
  html += `</div>`;
  area.innerHTML = html;
}
