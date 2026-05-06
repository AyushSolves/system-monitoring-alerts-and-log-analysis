const page = document.body.dataset.page;

function formatTime(isoString) {
  if (!isoString) {
    return "N/A";
  }
  const normalized = /(?:Z|[+-]\d{2}:\d{2})$/.test(isoString) ? isoString : `${isoString}Z`;
  return new Intl.DateTimeFormat("en-IN", {
    timeZone: "Asia/Kolkata",
    day: "numeric",
    month: "numeric",
    year: "numeric",
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
    hour12: true
  }).format(new Date(normalized));
}

function applySavedTheme() {
  const saved = localStorage.getItem("siem-theme") || "dark";
  document.documentElement.dataset.theme = saved;
}

function bindThemeToggle() {
  const toggle = document.getElementById("theme-toggle");
  if (!toggle) {
    return;
  }

  toggle.addEventListener("click", () => {
    const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = next;
    localStorage.setItem("siem-theme", next);
  });
}

function createLineChart(id, label, color) {
  const canvas = document.getElementById(id);
  if (!canvas || typeof Chart === "undefined") {
    if (id === "cpuChart") {
      document.getElementById("cpu-chart-fallback")?.classList.remove("hidden");
    }
    if (id === "analyticsCpuChart") {
      document.getElementById("analytics-cpu-chart-fallback")?.classList.remove("hidden");
    }
    return null;
  }

  return new Chart(canvas, {
    type: "line",
    data: {
      labels: [],
      datasets: [{
        label,
        data: [],
        borderColor: color,
        backgroundColor: `${color}33`,
        fill: true,
        tension: 0.35
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        y: {
          min: 0,
          max: 100
        }
      }
    }
  });
}

function createBarChart(id) {
  const canvas = document.getElementById(id);
  if (!canvas || typeof Chart === "undefined") {
    if (id === "alertChart") {
      document.getElementById("alert-chart-fallback")?.classList.remove("hidden");
    }
    if (id === "analyticsAlertChart") {
      document.getElementById("analytics-alert-chart-fallback")?.classList.remove("hidden");
    }
    return null;
  }

  return new Chart(canvas, {
    type: "bar",
    data: {
      labels: ["LOW", "MEDIUM", "HIGH"],
      datasets: [{
        label: "Alerts",
        data: [0, 0, 0],
        backgroundColor: ["#00ffb3", "#ffd166", "#ff5d73"]
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false
    }
  });
}

function renderAlertCards(containerId, alerts) {
  const container = document.getElementById(containerId);
  if (!container) {
    return;
  }

  if (!alerts.length) {
    container.innerHTML = '<div class="empty-state">No alerts detected yet.</div>';
    return;
  }

  container.innerHTML = alerts.slice().reverse().map((alert) => `
    <div class="alert-item severity-${alert.severity.toLowerCase()}">
      <div class="item-head">
        <span class="badge">${alert.severity}</span>
        <span>${formatTime(alert.timestamp)}</span>
      </div>
      <p>${alert.message}</p>
    </div>
  `).join("");
}

function renderLogCards(containerId, logs) {
  const container = document.getElementById(containerId);
  if (!container) {
    return;
  }

  if (!logs.length) {
    container.innerHTML = '<div class="empty-state">No logs collected yet.</div>';
    return;
  }

  container.innerHTML = logs.slice().reverse().map((log) => `
    <div class="log-item ${log.type === "error" ? "log-error" : ""}">
      <div class="item-head">
        <strong>${log.source}</strong>
        <span>${formatTime(log.timestamp)}</span>
      </div>
      <p><span class="log-type">${log.type}</span> ${log.message}</p>
    </div>
  `).join("");
}

async function loadDashboard() {
  const cpuChart = createLineChart("cpuChart", "CPU %", "#5b8cff");
  const alertChart = createBarChart("alertChart");

  async function refresh() {
    try {
      const response = await fetch("/api/refresh");
      const data = await response.json();
      if (data.status !== "ok") {
        return;
      }

      document.getElementById("cpu-value").textContent = `${data.current_metrics.cpu_percent}%`;
      document.getElementById("memory-value").textContent = `${data.current_metrics.memory_percent}%`;
      document.getElementById("alert-count").textContent = data.recent_alerts.length;
      document.getElementById("last-updated").textContent = `Last updated: ${formatTime(data.current_metrics.timestamp)}`;
      document.getElementById("summary-low").textContent = data.alert_summary.LOW;
      document.getElementById("summary-medium").textContent = data.alert_summary.MEDIUM;
      document.getElementById("summary-high").textContent = data.alert_summary.HIGH;

      const topSource = (data.top_sources || [])[0];
      document.getElementById("top-source").textContent = topSource ? topSource.source : "-";
      document.getElementById("top-source-count").textContent = topSource ? `${topSource.count} collected events` : "No events yet";
      renderAlertCards("alerts-panel", data.recent_alerts);
      renderLogCards("logs-panel", data.recent_logs);

      if (cpuChart) {
        cpuChart.data.labels = data.metrics_history.map((item) => formatTime(item.timestamp));
        cpuChart.data.datasets[0].data = data.metrics_history.map((item) => item.cpu_percent);
        cpuChart.update();
      }

      if (alertChart) {
        alertChart.data.datasets[0].data = [
          data.alert_summary.LOW,
          data.alert_summary.MEDIUM,
          data.alert_summary.HIGH
        ];
        alertChart.update();
      }
    } catch (error) {
      console.error("Dashboard refresh failed", error);
    }
  }

  await refresh();
  setInterval(refresh, 2000);
}

async function loadLogsPage() {
  const response = await fetch("/api/logs");
  const data = await response.json();
  const logs = data.logs || [];
  const search = document.getElementById("log-search");
  const source = document.getElementById("log-source-filter");
  const type = document.getElementById("log-type-filter");
  const sort = document.getElementById("log-sort");
  const count = document.getElementById("log-count");
  const table = document.getElementById("logs-table");

  function render() {
    let rows = logs.filter((log) => {
      const matchesSearch = log.message.toLowerCase().includes(search.value.toLowerCase());
      const matchesSource = source.value === "all" || log.source === source.value;
      const matchesType = type.value === "all" || log.type === type.value;
      return matchesSearch && matchesSource && matchesType;
    });

    rows = rows.sort((a, b) => {
      if (sort.value === "oldest") {
        return new Date(a.timestamp) - new Date(b.timestamp);
      }
      if (sort.value === "source") {
        return a.source.localeCompare(b.source);
      }
      return new Date(b.timestamp) - new Date(a.timestamp);
    });

    count.textContent = `${rows.length} entries`;
    table.innerHTML = `
      <table>
        <thead>
          <tr>
            <th>Timestamp</th>
            <th>Source</th>
            <th>Type</th>
            <th>Message</th>
          </tr>
        </thead>
        <tbody>
          ${rows.map((log) => `
            <tr class="${log.type === "error" ? "row-error" : ""}">
              <td>${formatTime(log.timestamp)}</td>
              <td>${log.source}</td>
              <td>${log.type}</td>
              <td>${log.message}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    `;
  }

  [search, source, type, sort].forEach((element) => {
    element.addEventListener("input", render);
    element.addEventListener("change", render);
  });
  render();
}

async function loadAlertsPage() {
  const response = await fetch("/api/alerts");
  const data = await response.json();
  const summary = data.summary || { LOW: 0, MEDIUM: 0, HIGH: 0 };
  document.getElementById("low-count").textContent = summary.LOW;
  document.getElementById("medium-count").textContent = summary.MEDIUM;
  document.getElementById("high-count").textContent = summary.HIGH;
  renderAlertCards("alerts-feed", data.alerts || []);
}

async function loadAnalyticsPage() {
  const cpuChart = createLineChart("analyticsCpuChart", "CPU %", "#7c5cff");
  const alertChart = createBarChart("analyticsAlertChart");
  try {
    const response = await fetch("/api/analytics");
    const data = await response.json();
    if (data.status !== "ok") {
      return;
    }

    if (cpuChart) {
      cpuChart.data.labels = data.metrics_history.map((item) => formatTime(item.timestamp));
      cpuChart.data.datasets[0].data = data.metrics_history.map((item) => item.cpu_percent);
      cpuChart.update();
    }

    if (alertChart) {
      alertChart.data.datasets[0].data = [
        data.alert_summary.LOW,
        data.alert_summary.MEDIUM,
        data.alert_summary.HIGH
      ];
      alertChart.update();
    }

    const topSourcesPanel = document.getElementById("top-sources-panel");
    if (topSourcesPanel) {
      const topSources = data.top_sources || [];
      topSourcesPanel.innerHTML = topSources.length
        ? topSources.map((item) => `<div class="status-row"><span>${item.source}</span><strong>${item.count}</strong></div>`).join("")
        : '<div class="empty-state">No source activity yet.</div>';
    }
  } catch (error) {
    console.error("Analytics refresh failed", error);
  }
}

function loadSettingsPage() {
  const form = document.getElementById("settings-form");
  if (!form) {
    return;
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    const payload = Object.fromEntries(new FormData(form).entries());
    const response = await fetch("/api/settings", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    });
    const data = await response.json();
    document.getElementById("settings-status").textContent =
      data.status === "ok" ? "Settings saved successfully." : "Unable to save settings.";
  });
}

applySavedTheme();
bindThemeToggle();

if (page === "dashboard") loadDashboard();
if (page === "logs") loadLogsPage();
if (page === "alerts") loadAlertsPage();
if (page === "analytics") loadAnalyticsPage();
if (page === "settings") loadSettingsPage();
