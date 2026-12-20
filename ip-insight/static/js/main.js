/* Single IP Lookup, Detect My IP, and Leaflet Map Controller */

(function () {
  const form = document.getElementById("lookup-form");
  const ipInput = document.getElementById("ip-input");
  const lookupBtn = document.getElementById("lookup-btn");
  const myIpBtn = document.getElementById("myip-btn");
  const alertBox = document.getElementById("lookup-alert");
  const loadingBox = document.getElementById("lookup-loading");
  const resultSection = document.getElementById("result-section");
  const copyJsonBtn = document.getElementById("copy-json-btn");

  let mapInstance = null;
  let markerInstance = null;
  let lastPayload = null;

  function showError(message) {
    alertBox.textContent = message;
    alertBox.classList.remove("hidden");
  }

  function clearError() {
    alertBox.textContent = "";
    alertBox.classList.add("hidden");
  }

  function setLoading(isLoading) {
    lookupBtn.disabled = isLoading;
    myIpBtn.disabled = isLoading;
    loadingBox.classList.toggle("hidden", !isLoading);
  }

  function valueOrDash(val) {
    if (val === null || val === undefined || String(val).trim() === "") {
      return "—";
    }
    return String(val);
  }

  function updateMap(lat, lon, ip, city, country, isp) {
    const mapStatus = document.getElementById("map-status");
    const hasCoords = typeof lat === "number" && typeof lon === "number";

    if (typeof L === "undefined") {
      mapStatus.textContent = "Map library unavailable offline";
      return;
    }

    if (!hasCoords) {
      mapStatus.textContent = "No coordinates returned for this IP";
      return;
    }

    mapStatus.textContent = `${lat.toFixed(4)}, ${lon.toFixed(4)}`;

    if (!mapInstance) {
      mapInstance = L.map("map").setView([lat, lon], 10);
      L.tileLayer("https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png", {
        maxZoom: 18,
        attribution: "&copy; OpenStreetMap contributors",
      }).addTo(mapInstance);
    } else {
      mapInstance.setView([lat, lon], 10);
    }

    const popupNode = document.createElement("div");
    const titleEl = document.createElement("strong");
    titleEl.textContent = ip;
    popupNode.appendChild(titleEl);
    popupNode.appendChild(document.createElement("br"));

    const locLine = document.createElement("span");
    locLine.textContent = [city, country].filter(Boolean).join(", ") || "Unknown location";
    popupNode.appendChild(locLine);
    popupNode.appendChild(document.createElement("br"));

    const ispLine = document.createElement("span");
    ispLine.textContent = isp || "Unknown ISP";
    popupNode.appendChild(ispLine);

    if (markerInstance) {
      markerInstance.setLatLng([lat, lon]);
      markerInstance.setPopupContent(popupNode);
    } else {
      markerInstance = L.marker([lat, lon]).addTo(mapInstance);
      markerInstance.bindPopup(popupNode);
    }

    markerInstance.openPopup();
    setTimeout(() => {
      if (mapInstance) mapInstance.invalidateSize();
    }, 60);
  }

  function renderResult(data) {
    lastPayload = data;
    resultSection.classList.remove("hidden");

    document.getElementById("res-ip").textContent = valueOrDash(data.ip);
    document.getElementById("res-version").textContent = `IPv${data.ip_version || 4}`;

    const cacheBadge = document.getElementById("res-cache-badge");
    if (data.cached) {
      cacheBadge.textContent = "Cached";
      cacheBadge.className = "badge badge-cached";
    } else {
      cacheBadge.textContent = "Live";
      cacheBadge.className = "badge badge-live";
    }

    const countryText = data.country
      ? data.country_code
        ? `${data.country} (${data.country_code})`
        : data.country
      : "—";

    document.getElementById("res-country").textContent = countryText;
    document.getElementById("res-region").textContent = valueOrDash(data.region);
    document.getElementById("res-city").textContent = valueOrDash(data.city);
    document.getElementById("res-zip").textContent = valueOrDash(data.zip_code);

    const coordsText =
      typeof data.lat === "number" && typeof data.lon === "number"
        ? `${data.lat}, ${data.lon}`
        : "—";
    document.getElementById("res-coords").textContent = coordsText;

    document.getElementById("res-timezone").textContent = valueOrDash(data.timezone);
    document.getElementById("res-isp").textContent = valueOrDash(data.isp);
    document.getElementById("res-org").textContent = valueOrDash(data.org);
    document.getElementById("res-asn").textContent = valueOrDash(data.asn);
    document.getElementById("res-hostname").textContent = data.hostname || "No PTR record";
    document.getElementById("res-timestamp").textContent = valueOrDash(data.timestamp);

    const anon = data.anonymity || {};
    document.getElementById("res-anonymity-provider").textContent = valueOrDash(anon.provider);
    const classification = anon.classification || "unknown";
    const classBadge = document.getElementById("res-anonymity-badge");
    classBadge.textContent = classification.replaceAll("_", " ");
    classBadge.className = `badge ${classification === "tor" ? "badge-error" : classification === "crawler" ? "badge-live" : "badge-neutral"}`;
    const risk = anon.risk_level || "low";
    const riskBadge = document.getElementById("res-risk-badge");
    riskBadge.textContent = `${risk} risk`;
    riskBadge.className = `badge ${risk === "high" ? "badge-error" : risk === "medium" ? "badge-cached" : "badge-live"}`;
    document.getElementById("res-anonymity-confidence").textContent = valueOrDash(anon.confidence);
    document.getElementById("res-bot-likelihood").textContent = valueOrDash(anon.bot_likelihood);
    const evidence = document.getElementById("res-anonymity-evidence");
    evidence.replaceChildren();
    (anon.evidence || []).forEach(function (item) {
      const li = document.createElement("li");
      li.textContent = item;
      evidence.appendChild(li);
    });

    updateMap(data.lat, data.lon, data.ip, data.city, data.country, data.isp);
  }

  async function runRequest(url) {
    clearError();
    setLoading(true);
    try {
      const response = await fetch(url, { headers: { Accept: "application/json" } });
      const data = await response.json();
      if (!response.ok) {
        showError(data.error || `Request failed with status ${response.status}.`);
        return;
      }
      if (data.ip) {
        ipInput.value = data.ip;
      }
      renderResult(data);
    } catch (_err) {
      showError("Network error while contacting the IP Insight backend.");
    } finally {
      setLoading(false);
    }
  }

  form.addEventListener("submit", function (event) {
    event.preventDefault();
    const rawIp = ipInput.value.trim();
    if (!rawIp) {
      showError("Please enter an IPv4 or IPv6 address.");
      return;
    }
    runRequest(`/api/lookup/${encodeURIComponent(rawIp)}`);
  });

  myIpBtn.addEventListener("click", function () {
    runRequest("/api/myip");
  });

  document.querySelectorAll(".example-ip").forEach(function (chip) {
    chip.addEventListener("click", function () {
      const sampleIp = chip.getAttribute("data-ip") || "";
      ipInput.value = sampleIp;
      runRequest(`/api/lookup/${encodeURIComponent(sampleIp)}`);
    });
  });

  copyJsonBtn.addEventListener("click", async function () {
    if (!lastPayload || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(lastPayload, null, 2));
      const original = copyJsonBtn.textContent;
      copyJsonBtn.textContent = "Copied!";
      setTimeout(() => {
        copyJsonBtn.textContent = original;
      }, 1500);
    } catch (_err) {
      showError("Clipboard access was denied by the browser.");
    }
  });

  // Auto-lookup if navigated via /?ip=...
  const params = new URLSearchParams(window.location.search);
  const initialIp = params.get("ip");
  if (initialIp) {
    ipInput.value = initialIp;
    runRequest(`/api/lookup/${encodeURIComponent(initialIp)}`);
  }
})();
