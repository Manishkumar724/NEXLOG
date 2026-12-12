/* Dedicated Analytics & Anomaly Detection Page */

const chartInstances = {};

document.addEventListener("DOMContentLoaded", () => {
  Chart.defaults.color = "#94a3b8";
  Chart.defaults.borderColor = "#1f2d47";

  renderAnalytics(window.NEXLOG_ANALYTICS_SUMMARY || {});

  document.getElementById("applyAnalyticsFilterBtn").addEventListener("click", async () => {
    const payload = {
      severity: document.getElementById("anSeverityFilter").value,
      start_time: document.getElementById("anStartTime").value,
      end_time: document.getElementById("anEndTime").value,
    };
    try {
      const res = await fetch("/api/analytics/summary", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (res.ok) {
        renderAnalytics(data);
        showToast("Analytics updated.", "success");
      } else {
        showToast(data.error || "Failed to update analytics.", "error");
      }
    } catch (err) {
      showToast("Network error while updating analytics.", "error");
    }
  });
});

function destroyIfExists(id) {
  if (chartInstances[id]) {
    chartInstances[id].destroy();
  }
}

function renderAnalytics(data) {
  const charts = data.charts || {};
  const sev = charts.severity_distribution || { labels: [], values: [] };
  const sevTotal = (sev.values || []).reduce((a, b) => a + b, 0);

  destroyIfExists("anSevChart");
  chartInstances.anSevChart = new Chart(document.getElementById("anSevChart"), {
    type: "doughnut",
    data: {
      labels: sevTotal ? sev.labels : ["No Data"],
      datasets: [{
        data: sevTotal ? sev.values : [1],
        backgroundColor: sevTotal ? ["#ef4444", "#f97316", "#eab308", "#06b6d4", "#8b5cf6", "#64748b"] : ["#1f2d47"],
        borderWidth: 0,
      }],
    },
    options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "right" } } },
  });

  const ew = charts.errors_vs_warnings || { labels: ["Critical", "Errors", "Warnings"], values: [0, 0, 0] };
  destroyIfExists("anErrWarnChart");
  chartInstances.anErrWarnChart = new Chart(document.getElementById("anErrWarnChart"), {
    type: "bar",
    data: {
      labels: ew.labels,
      datasets: [{ label: "Count", data: ew.values, backgroundColor: ["#ef4444", "#f97316", "#eab308"], borderRadius: 6 }],
    },
    options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } },
  });

  const tl = charts.timeline || { labels: [], total: [], errors: [] };
  destroyIfExists("anFreqChart");
  chartInstances.anFreqChart = new Chart(document.getElementById("anFreqChart"), {
    type: "line",
    data: {
      labels: tl.labels.length ? tl.labels : ["No Data"],
      datasets: [
        { label: "Total Events", data: tl.total.length ? tl.total : [0], borderColor: "#3b82f6", tension: 0.3 },
        { label: "Errors/Critical", data: tl.errors.length ? tl.errors : [0], borderColor: "#f97316", tension: 0.3 },
      ],
    },
    options: { responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } },
  });

  const rep = charts.repeated_errors || { labels: [], values: [] };
  destroyIfExists("anRepeatedChart");
  chartInstances.anRepeatedChart = new Chart(document.getElementById("anRepeatedChart"), {
    type: "bar",
    data: {
      labels: rep.labels.length ? rep.labels : ["No Repeated Errors"],
      datasets: [{ label: "Occurrences", data: rep.values.length ? rep.values : [0], backgroundColor: "#8b5cf6", borderRadius: 5 }],
    },
    options: { indexAxis: "y", responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { beginAtZero: true, ticks: { precision: 0 } } } },
  });

  const ext = charts.file_extensions || { labels: [], values: [] };
  const hasExt = ext.labels && ext.labels.length > 0;
  destroyIfExists("anExtChart");
  chartInstances.anExtChart = new Chart(document.getElementById("anExtChart"), {
    type: "doughnut",
    data: {
      labels: hasExt ? ext.labels.map(e => `.${e}`) : ["No Files"],
      datasets: [{ data: hasExt ? ext.values : [1], backgroundColor: hasExt ? ["#3b82f6", "#06b6d4", "#14b8a6", "#8b5cf6", "#f97316", "#eab308"] : ["#1f2d47"], borderWidth: 0 }],
    },
    options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: "right" } } },
  });

  const anomalies = data.anomalies || [];
  destroyIfExists("anAnomalyTimelineChart");
  chartInstances.anAnomalyTimelineChart = new Chart(document.getElementById("anAnomalyTimelineChart"), {
    type: "bar",
    data: {
      labels: anomalies.length ? anomalies.map(a => a.time_interval) : ["No Anomalies"],
      datasets: [{
        label: "Observed Frequency",
        data: anomalies.length ? anomalies.map(a => a.observed_frequency) : [0],
        backgroundColor: "#06b6d4",
        borderRadius: 6,
      }],
    },
    options: { responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true, ticks: { precision: 0 } } } },
  });

  const anomBox = document.getElementById("anomaliesList");
  if (!anomalies.length) {
    anomBox.innerHTML = `<div class="empty-state">No statistical anomalies or heuristic warnings detected for the current data.</div>`;
  } else {
    anomBox.innerHTML = anomalies.map((a) => `
      <div class="insight-item type-anomaly">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px;">
          <span class="insight-title">${escapeHtml(a.description)}</span>
          <span class="badge ${a.classification === 'Statistical anomaly' ? 'badge-CRITICAL' : 'badge-WARNING'}">${escapeHtml(a.classification)}</span>
        </div>
        <div class="insight-msg">
          <strong>Interval:</strong> ${escapeHtml(a.time_interval)} |
          <strong>Observed:</strong> ${a.observed_frequency} |
          <strong>Baseline:</strong> ${a.baseline_frequency} |
          <strong>Method:</strong> ${escapeHtml(a.detection_method)}
        </div>
        <div class="card-subtitle" style="margin-top:4px;">${escapeHtml(a.reason)}</div>
      </div>
    `).join("");
  }

  const insBox = document.getElementById("analyticsInsightsList");
  const insights = data.insights || [];
  insBox.innerHTML = insights.length
    ? insights.map((i) => `<div class="insight-item type-${i.type}"><div class="insight-title">${escapeHtml(i.title)}</div><div class="insight-msg">${escapeHtml(i.message)}</div></div>`).join("")
    : `<div class="empty-state">Insufficient data for insights.</div>`;
}
