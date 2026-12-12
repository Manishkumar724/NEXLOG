/* Report Generation & Download Handlers */

async function downloadBlob(url, payload, defaultFilename) {
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({ error: "Export failed." }));
      showToast(err.error || "Export failed.", "error");
      return;
    }
    const disp = res.headers.get("Content-Disposition") || "";
    const match = disp.match(/filename="([^"]+)"/);
    const filename = match ? match[1] : defaultFilename;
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
    showToast("Network error during export.", "error");
  }
}

document.addEventListener("DOMContentLoaded", () => {
  const pdfBtn = document.getElementById("downloadPdfBtn");
  if (pdfBtn) {
    pdfBtn.addEventListener("click", () => downloadBlob("/api/reports/pdf", {}, "nexlog_report.pdf"));
  }
  document.querySelectorAll(".csv-export-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const reportType = btn.dataset.type;
      downloadBlob("/api/reports/csv", { report_type: reportType }, `nexlog_${reportType}.csv`);
    });
  });
});
