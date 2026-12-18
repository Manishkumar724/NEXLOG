/* Advanced Log Analyzer UI */

let logTimelineChart = null;
let currentPage = 1;
let totalPages = 1;

document.addEventListener("DOMContentLoaded", () => {
  const dropzone = document.getElementById("logDropzone");
  const fileInput = document.getElementById("logFileInput");
  const nameLabel = document.getElementById("selectedLogName");
  let selectedLogFile = null;

  dropzone.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("dragover", (e) => { e.preventDefault(); dropzone.classList.add("dragover"); });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer.files.length) {
      selectedLogFile = e.dataTransfer.files[0];
      nameLabel.textContent = `Selected: ${selectedLogFile.name} (${formatBytes(selectedLogFile.size)})`;
    }
  });
  fileInput.addEventListener("change", () => {
    if (fileInput.files.length) {
      selectedLogFile = fileInput.files[0];
      nameLabel.textContent = `Selected: ${selectedLogFile.name} (${formatBytes(selectedLogFile.size)})`;
    }
  });

  document.getElementById("analyzeLogBtn").addEventListener("click", async () => {
    if (!selectedLogFile) {
      showToast("Please select a log file first.", "error");
      return;
    }
    const fd = new FormData();
    fd.append("file", selectedLogFile);
    const btn = document.getElementById("analyzeLogBtn");
    btn.disabled = true;
    try {
      const res = await fetch("/api/logs/analyze", { method: "POST", body: fd });
      const data = await res.json();
      if (!res.ok) {
        showToast(data.error || "Log analysis failed.", "error");
        return;
      }
      renderLogAnalysis(data);
      showToast(`Analyzed ${data.total_entries} log entries from ${data.filename}.`, "success");
    } catch (err) {
      showToast("Network error during log analysis.", "error");
    } finally {
      btn.disabled = false;
    }
  });

  document.getElementById("applyLogFilterBtn").addEventListener("click", () => fetchLogPage(1));
  document.getElementById("prevLogPageBtn").addEventListener("click", () => {
    if (currentPage > 1) fetchLogPage(currentPage - 1);
  });
  document.getElementById("nextLogPageBtn").addEventListener("click", () => {
    if (currentPage < totalPages) fetchLogPage(currentPage + 1);
  });
});

function renderLogAnalysis(data) {
  document.getElementById("logSummarySection").style.display = "block";
  const sev = data.severity_counts || {};
  document.getElementById("logSeverityCards").innerHTML = `
    <div class="stat-card"><div class="stat-label">Total Entries</div><div class="stat-value">${data.total_entries}</div></div>
    <div class="stat-card"><div class="stat-label">CRITICAL</div><div class="stat-value" style="color:var(--sev-critical);">${sev.CRITICAL || 0}</div></div>
    <div class="stat-card"><div class="stat-label">ERROR</div><div class="stat-value" style="color:var(--sev-error);">${sev.ERROR || 0}</div></div>
    <div class="stat-card"><div class="stat-label">WARNING</div><div class="stat-value" style="color:var(--sev-warning);">${sev.WARNING || 0}</div></div>
    <div class="stat-card"><div class="stat-label">INFO</div><div class="stat-value" style="color:var(--sev-info);">${sev.INFO || 0}</div></div>
    <div class="stat-card"><div class="stat-label">DEBUG</div><div class="stat-value" style="color:var(--sev-debug);">${sev.DEBUG || 0}</div></div>
  `;

  const truncNote = data.truncated ? " • Truncated to max line limit" : "";
  document.getElementById("logFormatBadge").textContent = `Format: ${data.dominant_format} • ${formatBytes(data.size_bytes)}${truncNote}`;

  const repBox = document.getElementById("repeatedErrorsBox");
  const reps = (data.error_patterns && data.error_patterns.repeated_errors) || [];
  if (!reps.length) {
    repBox.innerHTML = `<div class="empty-state">No repeated errors detected.</div>`;
  } else {
    repBox.innerHTML = reps.slice(0, 8).map((r) => `
      <div style="padding:10px 0;border-bottom:1px solid var(--border-subtle);display:flex;justify-content:space-between;gap:12px;">
        <div>
          <span class="badge badge-${r.severity}">${r.severity}</span>
          <span class="mono" style="margin-left:6px;">${escapeHtml(r.pattern)}</span>
        </div>
        <strong style="color:var(--accent-cyan);white-space:nowrap;">${r.count}x</strong>
      </div>
    `).join("");
  }

  const buckets = (data.anomalies && data.anomalies.timeline_buckets) || [];
  document.getElementById("logTimelineNote").textContent = data.has_timestamps
    ? "Grouped by timestamp"
    : "Timestamps missing — grouped by 50-line windows";

  const ctx = document.getElementById("logTimelineChart");
  if (logTimelineChart) logTimelineChart.destroy();
  logTimelineChart = new Chart(ctx, {
    type: "line",
    data: {
      labels: buckets.length ? buckets.map((b) => b.interval) : ["No Data"],
      datasets: [
        { label: "Errors/Critical", data: buckets.length ? buckets.map((b) => b.errors) : [0], borderColor: "#f97316", tension: 0.3 },
        { label: "Warnings", data: buckets.length ? buckets.map((b) => b.warnings) : [0], borderColor: "#eab308", tension: 0.3 },
      ],
    },
    options: { responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } },
  });

  currentPage = data.page || 1;
  totalPages = Math.max(1, Math.ceil((data.total_filtered || 0) / (data.page_size || 50)));
  renderLogTable(data.entries_page || [], data.total_filtered || 0);
}

async function fetchLogPage(page) {
  const payload = {
    query: document.getElementById("logSearchQuery").value,
    severity: document.getElementById("logSeverityFilter").value,
    source: document.getElementById("logSourceFilter").value,
    start_time: document.getElementById("logStartTime").value,
    end_time: document.getElementById("logEndTime").value,
    exact_phrase: document.getElementById("logExactChk").checked,
    case_sensitive: document.getElementById("logCaseChk").checked,
    page,
  };
  try {
    const res = await fetch("/api/logs/filter", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const data = await res.json();
    if (!res.ok) {
      showToast(data.error || "Filter failed.", "error");
      return;
    }
    currentPage = data.page;
    totalPages = data.total_pages;
    renderLogTable(data.entries_page, data.total_filtered);
  } catch (err) {
    showToast("Network error while filtering logs.", "error");
  }
}

function renderLogTable(entries, totalFiltered) {
  const tbody = document.getElementById("logTableBody");
  if (!entries.length) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-state">No log entries match the current filters.</td></tr>`;
  } else {
    tbody.innerHTML = entries.map((e) => `
      <tr>
        <td class="mono">${e.line_number}</td>
        <td class="mono" style="white-space:nowrap;">${escapeHtml(e.timestamp_display)}</td>
        <td><span class="badge badge-${e.severity}">${e.severity}</span></td>
        <td class="mono">${escapeHtml(e.source)}</td>
        <td class="mono">${escapeHtml(e.message)}</td>
      </tr>
    `).join("");
  }
  document.getElementById("logPaginationInfo").textContent = `Page ${currentPage} of ${totalPages} (${totalFiltered} matching entries)`;
  document.getElementById("prevLogPageBtn").disabled = currentPage <= 1;
  document.getElementById("nextLogPageBtn").disabled = currentPage >= totalPages;
}
