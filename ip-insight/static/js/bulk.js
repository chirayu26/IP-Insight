/* Bulk IP Upload and Results Table Controller */

(function () {
  const form = document.getElementById("bulk-form");
  const fileInput = document.getElementById("bulk-file-input");
  const dropzone = document.getElementById("bulk-dropzone");
  const selectedName = document.getElementById("selected-file-name");
  const submitBtn = document.getElementById("bulk-submit-btn");
  const alertBox = document.getElementById("bulk-alert");
  const loadingBox = document.getElementById("bulk-loading");
  const resultsSection = document.getElementById("bulk-results-section");
  const tbody = document.getElementById("bulk-tbody");
  const exportCsvLink = document.getElementById("bulk-export-csv");
  const exportJsonLink = document.getElementById("bulk-export-json");

  let selectedFile = null;

  function showError(message) {
    alertBox.textContent = message;
    alertBox.className = "alert alert-error";
    alertBox.classList.remove("hidden");
  }

  function clearError() {
    alertBox.textContent = "";
    alertBox.classList.add("hidden");
  }

  function setFile(file) {
    selectedFile = file || null;
    if (selectedFile) {
      selectedName.textContent = `${selectedFile.name} (${selectedFile.size} bytes)`;
      submitBtn.disabled = false;
    } else {
      selectedName.textContent = "No file selected (try sample/sample_ips.txt)";
      submitBtn.disabled = true;
    }
  }

  function renderResults(data) {
    resultsSection.classList.remove("hidden");

    document.getElementById("bulk-total-pill").textContent = `Total: ${data.total}`;
    document.getElementById("bulk-success-pill").textContent = `Succeeded: ${data.succeeded}`;
    document.getElementById("bulk-failed-pill").textContent = `Failed: ${data.failed}`;
    document.getElementById("bulk-cached-pill").textContent = `Cached: ${data.cached_hits}`;

    const batchParam = data.batch_id ? `&batch_id=${encodeURIComponent(data.batch_id)}` : "";
    exportCsvLink.href = `/api/export?type=bulk&format=csv${batchParam}`;
    exportJsonLink.href = `/api/export?type=bulk&format=json${batchParam}`;

    const fragment = document.createDocumentFragment();
    (data.results || []).forEach(function (item, idx) {
      const tr = document.createElement("tr");

      const tdIndex = document.createElement("td");
      tdIndex.textContent = String(idx + 1);
      tr.appendChild(tdIndex);

      const tdIp = document.createElement("td");
      tdIp.className = "mono";
      if (item.success && item.ip) {
        const link = document.createElement("a");
        link.className = "ip-link";
        link.href = `/?ip=${encodeURIComponent(item.ip)}`;
        link.textContent = item.ip;
        tdIp.appendChild(link);
      } else {
        tdIp.textContent = item.input || item.ip || "—";
      }
      tr.appendChild(tdIp);

      const tdStatus = document.createElement("td");
      const badge = document.createElement("span");
      if (!item.success) {
        badge.className = "badge badge-error";
        badge.textContent = "Failed";
      } else if (item.cached) {
        badge.className = "badge badge-cached";
        badge.textContent = "Cached";
      } else {
        badge.className = "badge badge-live";
        badge.textContent = "OK";
      }
      tdStatus.appendChild(badge);
      tr.appendChild(tdStatus);

      const tdLoc = document.createElement("td");
      tdLoc.textContent = item.success
        ? [item.city, item.country].filter(Boolean).join(", ") || "—"
        : "—";
      tr.appendChild(tdLoc);

      const tdIsp = document.createElement("td");
      tdIsp.textContent = item.success ? item.isp || "—" : "—";
      tr.appendChild(tdIsp);

      const tdAsn = document.createElement("td");
      tdAsn.className = "mono";
      tdAsn.textContent = item.success ? item.asn || "—" : "—";
      tr.appendChild(tdAsn);

      const tdNotes = document.createElement("td");
      if (item.success) {
        tdNotes.className = "mono";
        tdNotes.textContent = item.hostname || "No PTR record";
      } else {
        tdNotes.textContent = item.error || "Lookup failed";
      }
      tr.appendChild(tdNotes);

      fragment.appendChild(tr);
    });

    tbody.replaceChildren(fragment);
  }

  fileInput.addEventListener("change", function () {
    clearError();
    setFile(fileInput.files[0]);
  });

  dropzone.addEventListener("dragover", function (event) {
    event.preventDefault();
    dropzone.classList.add("drag-over");
  });

  dropzone.addEventListener("dragleave", function () {
    dropzone.classList.remove("drag-over");
  });

  dropzone.addEventListener("drop", function (event) {
    event.preventDefault();
    dropzone.classList.remove("drag-over");
    clearError();
    if (event.dataTransfer && event.dataTransfer.files.length > 0) {
      setFile(event.dataTransfer.files[0]);
    }
  });

  form.addEventListener("submit", async function (event) {
    event.preventDefault();
    if (!selectedFile) {
      showError("Please select a .txt or .csv file first.");
      return;
    }

    clearError();
    submitBtn.disabled = true;
    loadingBox.classList.remove("hidden");

    const formData = new FormData();
    formData.append("file", selectedFile);

    try {
      const response = await fetch("/api/bulk", {
        method: "POST",
        body: formData,
      });
      const data = await response.json();
      if (!response.ok) {
        showError(data.error || `Bulk upload failed (${response.status}).`);
        return;
      }
      renderResults(data);
    } catch (_err) {
      showError("Network error while processing bulk upload.");
    } finally {
      submitBtn.disabled = false;
      loadingBox.classList.add("hidden");
    }
  });
})();
