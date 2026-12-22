/* Bulk traffic map and filter controller */
(function () {
  window.BulkMap = {
    map: null,
    heat: null,
    clusters: null,
    markersLayer: null,
    markers: [],
    networkLinks: null,
    data: [],
    jobId: null,

    init(jobId, results) {
      this.jobId = jobId;
      this.data = results || [];
      const section = document.getElementById("bulk-map-section");
      if (!section) return;
      section.classList.remove("hidden");
      if (typeof L === "undefined") {
        const panel = document.getElementById("bulk-side-panel");
        if (panel) panel.innerHTML = "<h3>Map unavailable</h3><p>The Leaflet map library could not be loaded. Refresh the page and check network access to the CDN.</p>";
        return;
      }
      if (!this.map) {
        const mapContainer = document.getElementById("bulk-map");
        if (!mapContainer) return;
        this.map = L.map(mapContainer).setView([20, 0], 2);
        L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
          maxZoom: 18,
          attribution: "&copy; OpenStreetMap contributors",
        }).addTo(this.map);
        if (!this.map.getPane("bulk-network-pane")) {
          this.map.createPane("bulk-network-pane");
          this.map.getPane("bulk-network-pane").style.zIndex = 420;
        }
        if (!this.map.getPane("bulk-ip-pane")) {
          this.map.createPane("bulk-ip-pane");
          this.map.getPane("bulk-ip-pane").style.zIndex = 650;
          this.map.getPane("bulk-ip-pane").style.pointerEvents = "auto";
        }
        this.clusters = typeof L.markerClusterGroup === "function"
          ? L.markerClusterGroup()
          : L.layerGroup();
        this.map.addLayer(this.clusters);
        this.markersLayer = L.layerGroup().addTo(this.map);
        this.networkLinks = L.layerGroup().addTo(this.map);
      }
      this.populateFilters();
      this.applyFilters();
      setTimeout(() => this.map.invalidateSize(), 100);
    },

    populateFilters() {
      const select = document.getElementById("bulk-country-filter");
      if (!select) return;
      const countries = [...new Set(this.data.map(r => r.country).filter(Boolean))].sort();
      select.replaceChildren(new Option("All countries", ""));
      countries.forEach(c => select.add(new Option(c, c)));
    },

    applyFilters() {
      if (!this.map || typeof L === "undefined") return;
      const countryFilter = document.getElementById("bulk-country-filter");
      const minHitsFilter = document.getElementById("bulk-min-hits");
      const networkFilter = document.getElementById("bulk-network-mode");
      if (!countryFilter || !minHitsFilter || !networkFilter) return;
      const country = countryFilter.value;
      const minHits = Number(minHitsFilter.value);
      const checked = new Set([...document.querySelectorAll("#bulk-classification-filter input:checked")].map(i => i.value));
      const networkMode = networkFilter.value;
      const filtered = this.data.filter(r =>
        (!country || r.country === country) &&
        (r.hits || 1) >= minHits &&
        checked.has((r.anonymity && r.anonymity.classification) || "unknown")
      );

      this.clusters.clearLayers();
      if (this.markersLayer) this.markersLayer.clearLayers();
      if (this.networkLinks) this.networkLinks.clearLayers();
      if (this.heat) this.map.removeLayer(this.heat);
      const heatPoints = [];
      const bounds = [];
      const grouped = new Map();
      filtered.forEach(r => {
        const lat = Number(r.lat);
        const lon = Number(r.lon);
        if (!Number.isFinite(lat) || !Number.isFinite(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180) return;
        const key = `${lat.toFixed(4)},${lon.toFixed(4)}`;
        if (!grouped.has(key)) grouped.set(key, {lat, lon, ips:[], hits:0, country:r.country, city:r.city, providers:{}, asns:new Set(), classifications:new Set()});
        const g = grouped.get(key);
        g.ips.push(r.ip); g.hits += r.hits || 1;
        const provider = r.anonymity && r.anonymity.provider ? r.anonymity.provider : (r.isp || "Unknown");
        g.providers[provider] = (g.providers[provider] || 0) + (r.hits || 1);
        if (r.asn) g.asns.add(r.asn.trim());
        g.classifications.add((r.anonymity && r.anonymity.classification) || "unknown");
      });

      grouped.forEach(g => {
        const topProvider = Object.entries(g.providers).sort((a,b)=>b[1]-a[1])[0]?.[0] || "Unknown";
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
        const pinSize = Math.max(34, Math.min(48, 30 + Math.log2(g.hits + 1) * 3));
        const ipIcon = L.divIcon({
          className: "bulk-ip-marker",
          html: `<div class="bulk-ip-signal" style="width:${pinSize}px;height:${pinSize}px">
                   <span class="bulk-ip-halo"></span>
                   <span class="bulk-ip-core">${g.ips.length}</span>
                 </div>`,
          iconSize: [pinSize, pinSize],
          iconAnchor: [pinSize / 2, pinSize / 2],
        });
        const marker = L.marker([g.lat, g.lon], {
          pane: "bulk-ip-pane",
          icon: ipIcon,
          zIndexOffset: 1000,
          riseOnHover: true,
        }).bindPopup(popup);
        const tooltipText = g.ips.length <= 3
          ? g.ips.join(", ")
          : `${g.ips.slice(0, 3).join(", ")} +${g.ips.length - 3}`;
        marker.bindTooltip(tooltipText, {
          direction: "top",
          offset: [0, -pinSize / 2],
          permanent: false,
          className: "bulk-ip-tooltip",
        });
        if (this.markersLayer) this.markersLayer.addLayer(marker);
        else this.map.addLayer(marker);
      });

      const edgeCount = this.renderNetworkLinks(grouped, networkMode);

      if (typeof L.heatLayer === "function" && heatPoints.length) {
        this.heat = L.heatLayer(heatPoints,{radius:25,blur:18,maxZoom:10}).addTo(this.map);
      }
      if (bounds.length) this.map.fitBounds(bounds,{padding:[30,30],maxZoom:8});
      this.renderSidePanel(filtered, edgeCount, networkMode);
      if (!bounds.length) {
        const panel = document.getElementById("bulk-side-panel");
        if (panel) {
          panel.insertAdjacentHTML("afterbegin", "<h3>No mappable locations</h3><p>The filtered IPs do not have valid latitude and longitude values.</p>");
        }
      }
      document.querySelectorAll("#bulk-tbody tr").forEach(tr => {
        tr.hidden = !filtered.some(r => tr.dataset.ip === r.ip);
      });
    },

    haversine(a, b) {
      const toRadians = value => value * Math.PI / 180;
      const dLat = toRadians(b.lat - a.lat);
      const dLon = toRadians(b.lon - a.lon);
      const lat1 = toRadians(a.lat);
      const lat2 = toRadians(b.lat);
      const h = Math.sin(dLat / 2) ** 2 + Math.cos(lat1) * Math.cos(lat2) * Math.sin(dLon / 2) ** 2;
      return 6371 * 2 * Math.atan2(Math.sqrt(h), Math.sqrt(1 - h));
    },

    renderNetworkLinks(grouped, mode) {
      if (!this.networkLinks || mode === "none" || grouped.size < 2) return 0;
      const nodes = [...grouped.entries()].map(([key, group]) => ({
        key,
        lat: group.lat,
        lon: group.lon,
        ips: group.ips,
        asns: [...(group.asns || [])],
        provider: Object.entries(group.providers || {}).sort((a, b) => b[1] - a[1])[0]?.[0] || "",
      }));
      const edges = [];
      const seen = new Set();

      const addEdge = (a, b, label) => {
        if (a.key === b.key) return;
        const pair = [a.key, b.key].sort().join("|");
        if (seen.has(pair) || edges.length >= 150) return;
        seen.add(pair);
        edges.push({a, b, label});
      };

      if (mode === "asn" || mode === "provider") {
        const relationships = new Map();
        nodes.forEach(node => {
            const labels = mode === "asn" ? node.asns : [node.provider].filter(Boolean);
            labels.forEach(label => {
              if (!relationships.has(label)) relationships.set(label, new Set());
              relationships.get(label).add(node);
            });
        });
        relationships.forEach((locationMap, label) => {
            const locations = [...locationMap].filter(Boolean);
          locations.forEach((node, index) => {
            locations.slice(index + 1).forEach(other => addEdge(node, other, label));
          });
        });
      } else {
        nodes.forEach(node => {
          const nearest = nodes
            .filter(other => other.key !== node.key)
            .sort((a, b) => this.haversine(node, a) - this.haversine(node, b))
            .slice(0, 2);
          nearest.forEach(other => addEdge(node, other, "Nearest location"));
        });
      }

      edges.forEach(edge => {
        const line = L.polyline(
          [[edge.a.lat, edge.a.lon], [edge.b.lat, edge.b.lon]],
          {
            pane:"bulk-network-pane",
            className:"bulk-network-line",
            color:"#ffcc00",
            weight:4,
            opacity:1,
            dashArray:"10 7",
          }
        );
        line.bindPopup(`<strong>${this.escape(edge.label)}</strong><br>${edge.a.ips.length + edge.b.ips.length} IPs connected`);
        this.networkLinks.addLayer(line);
      });
      return edges.length;
    },

    colorFor(classification) {
      return {isp:"#3388ff",hosting:"#ff8c00",vpn:"#a855f7",private_relay:"#a855f7",proxy:"#a855f7",tor:"#dc2626",crawler:"#16a34a"}[classification] || "#777777";
    },

    renderSidePanel(filtered, edgeCount = 0, networkMode = "none") {
      const top = (field) => {
        const counts = {};
        filtered.forEach(r => { const key=r[field]||"Unknown"; counts[key]=(counts[key]||0)+(r.hits||1); });
        return Object.entries(counts).sort((a,b)=>b[1]-a[1]).slice(0,5);
      };
      const providerCounts = {};
      filtered.forEach(r => { const p=r.anonymity?.provider||r.isp||"Unknown"; providerCounts[p]=(providerCounts[p]||0)+(r.hits||1); });
      const list = (title, items) => `<h3>${title}</h3><ol>${items.map(i=>`<li>${this.escape(i[0])} <strong>${i[1]}</strong></li>`).join("")}</ol>`;
      const panel = document.getElementById("bulk-side-panel");
      if (!panel) return;
      const networkLabel = networkMode === "none" ? "Network links hidden" : `${edgeCount} network links`;
      panel.innerHTML = `<h3>Network topology</h3><p>${this.escape(networkLabel)}</p>`+list("Top countries",top("country"))+list("Top cities",top("city"))+list("Top providers / ASNs",Object.entries(providerCounts).sort((a,b)=>b[1]-a[1]).slice(0,5));
    },

    escape(value) {
      const div=document.createElement("div"); div.textContent=String(value); return div.innerHTML;
    },
  };

  ["bulk-country-filter","bulk-min-hits","bulk-network-mode"].forEach(id => {
    const el=document.getElementById(id);
    if (el) el.addEventListener(el.tagName==="SELECT"?"change":"input",()=> {
      const label=document.getElementById("bulk-min-hits-value");
      const minHits=document.getElementById("bulk-min-hits");
      if(label && minHits) label.textContent=minHits.value;
      if(window.BulkMap.data.length) window.BulkMap.applyFilters();
    });
  });
  document.querySelectorAll("#bulk-classification-filter input").forEach(i=>i.addEventListener("change",()=>window.BulkMap.applyFilters()));
})();
