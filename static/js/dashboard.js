/* Overview Dashboard Charts */

document.addEventListener("DOMContentLoaded", () => {
  const data = window.NEXLOG_INITIAL_SUMMARY || {};
  const charts = data.charts || {};
  Chart.defaults.color = "#94a3b8";
  Chart.defaults.borderColor = "#1f2d47";

  const sev = charts.severity_distribution || { labels: [], values: [] };
  const sevTotal = (sev.values || []).reduce((a, b) => a + b, 0);
  const sevCanvas = document.getElementById("dashSeverityChart");
  if (sevCanvas) {
    new Chart(sevCanvas, {
      type: "doughnut",
      data: {
        labels: sevTotal ? sev.labels : ["No Log Data"],
        datasets: [{
          data: sevTotal ? sev.values : [1],
          backgroundColor: sevTotal
            ? ["#ef4444", "#f97316", "#eab308", "#06b6d4", "#8b5cf6", "#64748b"]
            : ["#1f2d47"],
          borderWidth: 0,
        }],
      },
      options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "right" } } },
    });
  }

  const ew = charts.errors_vs_warnings || { labels: ["Critical", "Errors", "Warnings"], values: [0, 0, 0] };
  const ewCanvas = document.getElementById("dashErrWarnChart");
  if (ewCanvas) {
    new Chart(ewCanvas, {
      type: "bar",
      data: {
        labels: ew.labels,
        datasets: [{
          label: "Events",
          data: ew.values,
          backgroundColor: ["#ef4444", "#f97316", "#eab308"],
          borderRadius: 6,
        }],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: { legend: { display: false } },
        scales: { y: { beginAtZero: true, ticks: { precision: 0 } } },
      },
    });
  }

  const tl = charts.timeline || { labels: [], errors: [], warnings: [], has_timestamps: false };
  const tlSub = document.getElementById("dashTimelineSub");
  if (tlSub && tl.labels.length) {
    tlSub.textContent = tl.has_timestamps ? "Grouped by timestamp interval" : "No timestamps found (line windows)";
  }
  const tlCanvas = document.getElementById("dashTimelineChart");
  if (tlCanvas) {
    new Chart(tlCanvas, {
      type: "line",
      data: {
        labels: tl.labels.length ? tl.labels : ["No Data"],
        datasets: [
          {
            label: "Errors & Critical",
            data: tl.errors.length ? tl.errors : [0],
            borderColor: "#f97316",
            backgroundColor: "rgba(249,115,22,0.15)",
            tension: 0.3,
            fill: true,
          },
          {
            label: "Warnings",
            data: tl.warnings.length ? tl.warnings : [0],
            borderColor: "#eab308",
            tension: 0.3,
          },
        ],
      },
      options: {
        responsive: true,
        maintainAspectRatio: false,
        scales: { y: { beginAtZero: true, ticks: { precision: 0 } } },
      },
    });
  }

  const ext = charts.file_extensions || { labels: [], values: [] };
  const extCanvas = document.getElementById("dashExtChart");
  if (extCanvas) {
    const hasExt = ext.labels && ext.labels.length > 0;
    new Chart(extCanvas, {
      type: "doughnut",
      data: {
        labels: hasExt ? ext.labels.map(e => `.${e}`) : ["No Files Yet"],
        datasets: [{
          data: hasExt ? ext.values : [1],
          backgroundColor: hasExt
            ? ["#3b82f6", "#06b6d4", "#14b8a6", "#8b5cf6", "#f97316", "#eab308"]
            : ["#1f2d47"],
          borderWidth: 0,
        }],
      },
      options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "right" } } },
    });
  }
});
