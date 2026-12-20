/* Bulk traffic map and filter controller */
(function () {
  window.BulkMap = {
    map: null,
    heat: null,
    clusters: null,
    markers: [],
    data: [],
    jobId: null,

    init(jobId, results) {
      this.jobId = jobId;
      this.data = results || [];
      const section = document.getElementById("bulk-map-section");
      section.classList.remove("hidden");
      if (typeof L === "undefined") return;
      if (!this.map) {
        this.map = L.map("bulk-map").setView([20, 0], 2);
        L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
          maxZoom: 18,
          attribution: "&copy; OpenStreetMap contributors",
        }).addTo(this.map);
        this.clusters = L.markerClusterGroup();
        this.map.addLayer(this.clusters);
      }
      this.populateFilters();
      this.applyFilters();
      setTimeout(() => this.map.invalidateSize(), 100);
    },

    populateFilters() {
      const select = document.getElementById("bulk-country-filter");
      const countries = [...new Set(this.data.map(r => r.country).filter(Boolean))].sort();
      select.replaceChildren(new Option("All countries", ""));
      countries.forEach(c => select.add(new Option(c, c)));
    },

    applyFilters() {
      if (!this.map || typeof L === "undefined") return;
      const country = document.getElementById("bulk-country-filter").value;
      const minHits = Number(document.getElementById("bulk-min-hits").value);
      const checked = new Set([...document.querySelectorAll("#bulk-classification-filter input:checked")].map(i => i.value));
      const filtered = this.data.filter(r =>
        (!country || r.country === country) &&
        (r.hits || 1) >= minHits &&
        checked.has((r.anonymity && r.anonymity.classification) || "unknown")
      );

      this.clusters.clearLayers();
      if (this.heat) this.map.removeLayer(this.heat);
      const heatPoints = [];
      const bounds = [];
      const grouped = new Map();
      filtered.forEach(r => {
        if (typeof r.lat !== "number" || typeof r.lon !== "number") return;
        const key = `${r.lat.toFixed(4)},${r.lon.toFixed(4)}`;
        if (!grouped.has(key)) grouped.set(key, {lat:r.lat, lon:r.lon, ips:[], hits:0, country:r.country, city:r.city, providers:{}, classifications:new Set()});
        const g = grouped.get(key);
        g.ips.push(r.ip); g.hits += r.hits || 1;
        const provider = r.anonymity && r.anonymity.provider ? r.anonymity.provider : (r.isp || "Unknown");
        g.providers[provider] = (g.providers[provider] || 0) + (r.hits || 1);
        g.classifications.add((r.anonymity && r.anonymity.classification) || "unknown");
      });

      grouped.forEach(g => {
        const topProvider = Object.entries(g.providers).sort((a,b)=>b[1]-a[1])[0]?.[0] || "Unknown";
        const classification = g.classifications.values().next().value || "unknown";
        const color = this.colorFor(classification);
        heatPoints.push([g.lat, g.lon, Math.max(1, g.hits)]);
        bounds.push([g.lat,g.lon]);
        const popup = document.createElement("div");
        const location = [g.city,g.country].filter(Boolean).join(", ") || "Unknown location";
        popup.appendChild(document.createTextNode(location));
        popup.appendChild(document.createElement("br"));
        popup.appendChild(document.createTextNode(`Unique IPs: ${g.ips.length}; Total hits: ${g.hits}`));
        popup.appendChild(document.createElement("br"));
        popup.appendChild(document.createTextNode(`Top provider: ${topProvider}`));
        popup.appendChild(document.createElement("br"));
        popup.appendChild(document.createTextNode(g.ips.length <= 10 ? g.ips.join(", ") : `${g.ips.slice(0,10).join(", ")} +${g.ips.length-10} more`));
        const marker = L.circleMarker([g.lat,g.lon], {radius:Math.min(18,6+Math.log2(g.hits+1)),color:"#fff",weight:1,fillColor:color,fillOpacity:.9}).bindPopup(popup);
        this.clusters.addLayer(marker);
      });

      if (typeof L.heatLayer === "function" && heatPoints.length) {
        this.heat = L.heatLayer(heatPoints,{radius:25,blur:18,maxZoom:10}).addTo(this.map);
      }
      if (bounds.length) this.map.fitBounds(bounds,{padding:[30,30],maxZoom:8});
      this.renderSidePanel(filtered);
      document.querySelectorAll("#bulk-tbody tr").forEach(tr => {
        tr.hidden = !filtered.some(r => tr.dataset.ip === r.ip);
      });
    },

    colorFor(classification) {
      return {isp:"#3388ff",hosting:"#ff8c00",vpn:"#a855f7",private_relay:"#a855f7",proxy:"#a855f7",tor:"#dc2626",crawler:"#16a34a"}[classification] || "#777777";
    },

    renderSidePanel(filtered) {
      const top = (field) => {
        const counts = {};
        filtered.forEach(r => { const key=r[field]||"Unknown"; counts[key]=(counts[key]||0)+(r.hits||1); });
        return Object.entries(counts).sort((a,b)=>b[1]-a[1]).slice(0,5);
      };
      const providerCounts = {};
      filtered.forEach(r => { const p=r.anonymity?.provider||r.isp||"Unknown"; providerCounts[p]=(providerCounts[p]||0)+(r.hits||1); });
      const list = (title, items) => `<h3>${title}</h3><ol>${items.map(i=>`<li>${this.escape(i[0])} <strong>${i[1]}</strong></li>`).join("")}</ol>`;
      const panel = document.getElementById("bulk-side-panel");
      panel.innerHTML = list("Top countries",top("country"))+list("Top cities",top("city"))+list("Top providers / ASNs",Object.entries(providerCounts).sort((a,b)=>b[1]-a[1]).slice(0,5));
    },

    escape(value) {
      const div=document.createElement("div"); div.textContent=String(value); return div.innerHTML;
    },
  };

  ["bulk-country-filter","bulk-min-hits"].forEach(id => {
    const el=document.getElementById(id);
    if (el) el.addEventListener(el.tagName==="SELECT"?"change":"input",()=> {
      const label=document.getElementById("bulk-min-hits-value");
      if(label) label.textContent=document.getElementById("bulk-min-hits").value;
      if(window.BulkMap.data.length) window.BulkMap.applyFilters();
    });
  });
  document.querySelectorAll("#bulk-classification-filter input").forEach(i=>i.addEventListener("change",()=>window.BulkMap.applyFilters()));
})();
