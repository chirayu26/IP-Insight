/* Monitoring Dashboard Charts & KPI Controller */

(function () {
  const refreshBtn = document.getElementById("refresh-stats-btn");
  const alertBox = document.getElementById("dashboard-alert");

  let dailyChart = null;
  let countriesChart = null;
  let ispsChart = null;
  let trafficChart = null;

  function showError(message) {
    alertBox.textContent = message;
    alertBox.classList.remove("hidden");
  }

  function clearError() {
    alertBox.textContent = "";
    alertBox.classList.add("hidden");
  }

  function getThemeColors() {
    const styles = getComputedStyle(document.documentElement);
    return {
      text: styles.getPropertyValue("--text-heading").trim() || "#ffffff",
      muted: styles.getPropertyValue("--text-body").trim() || "#c9bdb3",
      border: styles.getPropertyValue("--border-subtle").trim() || "rgba(255, 179, 71, 0.16)",
      accent: styles.getPropertyValue("--accent").trim() || "#ff7a00",
      amber: styles.getPropertyValue("--accent-amber").trim() || "#ffb347",
    };
  }

  function destroyCharts() {
    if (dailyChart) {
      dailyChart.destroy();
      dailyChart = null;
    }
    if (countriesChart) {
      countriesChart.destroy();
      countriesChart = null;
    }
    if (ispsChart) {
      ispsChart.destroy();
      ispsChart = null;
    }
    if (trafficChart) { trafficChart.destroy(); trafficChart = null; }
  }

  function renderCharts(stats) {
    destroyCharts();

    const dailyEmpty = document.getElementById("daily-empty");
    const countriesEmpty = document.getElementById("countries-empty");
    const ispsEmpty = document.getElementById("isps-empty");

    if (typeof Chart === "undefined") {
      showError("Chart.js could not be loaded (offline or CDN blocked).");
      return;
    }

    const palette = getThemeColors();
    const barColors = ["#ff7a00", "#ffb347", "#e05a00", "#fbbf24", "#c2410c"];

    // 1. Lookups per day
    const dailyData = stats.lookups_per_day || [];
    dailyEmpty.classList.toggle("hidden", dailyData.length > 0);
    if (dailyData.length > 0) {
      dailyChart = new Chart(document.getElementById("daily-chart"), {
        type: "line",
        data: {
          labels: dailyData.map((d) => d.date),
          datasets: [
            {
              label: "Lookups",
              data: dailyData.map((d) => d.count),
              borderColor: palette.accent,
              backgroundColor: "rgba(255, 122, 0, 0.18)",
              fill: true,
              tension: 0.25,
              pointRadius: 4,
              pointBackgroundColor: palette.amber,
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: { labels: { color: palette.text } },
          },
          scales: {
            x: {
              ticks: { color: palette.muted },
              grid: { color: palette.border },
            },
            y: {
              beginAtZero: true,
              ticks: { precision: 0, color: palette.muted },
              grid: { color: palette.border },
            },
          },
        },
      });
    }

    // 2. Top 5 Countries
    const countries = stats.top_countries || [];
    countriesEmpty.classList.toggle("hidden", countries.length > 0);
    if (countries.length > 0) {
      countriesChart = new Chart(document.getElementById("countries-chart"), {
        type: "bar",
        data: {
          labels: countries.map((c) => c.country),
          datasets: [
            {
              label: "Lookups",
              data: countries.map((c) => c.count),
              backgroundColor: barColors,
              borderRadius: 8,
            },
          ],
        },
        options: {
          indexAxis: "y",
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            x: {
              beginAtZero: true,
              ticks: { precision: 0, color: palette.muted },
              grid: { color: palette.border },
            },
            y: {
              ticks: { color: palette.text },
              grid: { display: false },
            },
          },
        },
      });
    }

    // 3. Top 5 ISPs
    const isps = stats.top_isps || [];
    ispsEmpty.classList.toggle("hidden", isps.length > 0);
    if (isps.length > 0) {
      ispsChart = new Chart(document.getElementById("isps-chart"), {
        type: "doughnut",
        data: {
          labels: isps.map((i) => i.isp),
          datasets: [
            {
              data: isps.map((i) => i.count),
              backgroundColor: barColors,
              borderWidth: 2,
              borderColor: "#140b05",
            },
          ],
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: {
            legend: {
              position: "bottom",
              labels: { color: palette.text, boxWidth: 12 },
            },
          },
        },
      });
    }

    const traffic = stats.traffic_by_type || [];
    const trafficEmpty = document.getElementById("traffic-type-empty");
    trafficEmpty.classList.toggle("hidden", traffic.length > 0);
    if (traffic.length > 0) {
      trafficChart = new Chart(document.getElementById("traffic-type-chart"), {
        type: "doughnut",
        data: {
          labels: traffic.map(i => i.classification),
          datasets: [{data: traffic.map(i => i.count), backgroundColor:["#3388ff","#ff8c00","#a855f7","#dc2626","#16a34a","#777777"], borderColor:"#140b05",borderWidth:2}],
        },
        options:{responsive:true,maintainAspectRatio:false,plugins:{legend:{position:"bottom",labels:{color:palette.text,boxWidth:12}}}},
      });
    }
    const providerRows=document.getElementById("top-providers-table");
    providerRows.replaceChildren();
    (stats.top_providers || []).forEach(item=>{
      const tr=document.createElement("tr");
      const provider=document.createElement("td");provider.textContent=item.provider;
      const count=document.createElement("td");count.textContent=String(item.count);
      tr.appendChild(provider);tr.appendChild(count);providerRows.appendChild(tr);
    });
  }

  function renderKpis(stats) {
    document.getElementById("stat-total-lookups").textContent = String(stats.total_lookups || 0);
    document.getElementById("stat-unique-ips").textContent = String(stats.unique_ips || 0);

    const topCountry = (stats.top_countries || [])[0];
    document.getElementById("stat-top-country").textContent = topCountry
      ? `${topCountry.country} (${topCountry.count})`
      : "—";

    const topIsp = (stats.top_isps || [])[0];
    document.getElementById("stat-top-isp").textContent = topIsp
      ? `${topIsp.isp} (${topIsp.count})`
      : "—";
  }

  async function loadStats() {
    clearError();
    try {
      const response = await fetch("/api/stats");
      const data = await response.json();
      if (!response.ok) {
        showError(data.error || "Failed to load dashboard statistics.");
        return;
      }
      renderKpis(data);
      renderCharts(data);
    } catch (_err) {
      showError("Network error while loading dashboard statistics.");
    }
  }

  refreshBtn.addEventListener("click", loadStats);
  loadStats();
})();
