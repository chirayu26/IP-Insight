/* Lookup History Search, Pagination, and Clear All Controller */

(function () {
  const searchForm = document.getElementById("history-search-form");
  const searchInput = document.getElementById("history-search-input");
  const clearSearchBtn = document.getElementById("clear-search-btn");
  const deleteAllBtn = document.getElementById("delete-all-btn");
  const alertBox = document.getElementById("history-alert");
  const summaryEl = document.getElementById("history-summary");
  const tbody = document.getElementById("history-tbody");
  const prevBtn = document.getElementById("prev-page-btn");
  const nextBtn = document.getElementById("next-page-btn");
  const pageIndicator = document.getElementById("page-indicator");
  const classificationFilter = document.getElementById("history-classification-filter");

  const dialog = document.getElementById("confirm-delete-dialog");
  const cancelDeleteBtn = document.getElementById("cancel-delete-btn");
  const confirmDeleteBtn = document.getElementById("confirm-delete-btn");

  let currentPage = 1;
  let currentQuery = "";
  let totalPages = 1;
  let currentClassification = "";

  function showAlert(message, type) {
    alertBox.textContent = message;
    alertBox.className = `alert ${type === "success" ? "alert-success" : "alert-error"}`;
    alertBox.classList.remove("hidden");
  }

  function clearAlert() {
    alertBox.classList.add("hidden");
    alertBox.textContent = "";
  }

  function renderEmptyRow(text) {
    tbody.replaceChildren();
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 9;
    td.className = "empty-cell";
    td.textContent = text;
    tr.appendChild(td);
    tbody.appendChild(tr);
  }

  function renderRows(items) {
    if (!items || items.length === 0) {
      renderEmptyRow(currentQuery ? "No matching lookup records found." : "No lookup history yet.");
      return;
    }

    const fragment = document.createDocumentFragment();
    items.forEach(function (item) {
      const tr = document.createElement("tr");

      // IP link
      const tdIp = document.createElement("td");
      const link = document.createElement("a");
      link.className = "ip-link";
      link.href = `/?ip=${encodeURIComponent(item.ip)}`;
      link.textContent = item.ip;
      tdIp.appendChild(link);
      tr.appendChild(tdIp);

      // Location
      const tdLoc = document.createElement("td");
      tdLoc.textContent = [item.city, item.country].filter(Boolean).join(", ") || "—";
      tr.appendChild(tdLoc);

      // ISP / Org
      const tdIsp = document.createElement("td");
      tdIsp.textContent = item.isp || item.org || "—";
      tr.appendChild(tdIsp);

      // ASN
      const tdAsn = document.createElement("td");
      tdAsn.className = "mono";
      tdAsn.textContent = item.asn || "—";
      tr.appendChild(tdAsn);

      const tdClass = document.createElement("td");
      const classBadge = document.createElement("span");
      const classification = item.anonymity?.classification || "unknown";
      classBadge.className = classification === "tor" ? "badge badge-error" : classification === "crawler" ? "badge badge-live" : "badge badge-neutral";
      classBadge.textContent = classification.replaceAll("_", " ");
      tdClass.appendChild(classBadge);
      tr.appendChild(tdClass);

      const tdProvider = document.createElement("td");
      tdProvider.textContent = item.anonymity?.provider || "—";
      tr.appendChild(tdProvider);

      // Hostname
      const tdHost = document.createElement("td");
      tdHost.className = "mono";
      tdHost.textContent = item.hostname || "—";
      tr.appendChild(tdHost);

      // Source badge
      const tdSource = document.createElement("td");
      const badge = document.createElement("span");
      badge.className = item.cached ? "badge badge-cached" : "badge badge-live";
      badge.textContent = item.cached ? "Cached" : "Live";
      tdSource.appendChild(badge);
      tr.appendChild(tdSource);

      // Timestamp
      const tdTime = document.createElement("td");
      tdTime.className = "mono";
      tdTime.textContent = item.timestamp || "—";
      tr.appendChild(tdTime);

      fragment.appendChild(tr);
    });

    tbody.replaceChildren(fragment);
  }

  async function loadHistory(page) {
    clearAlert();
    try {
      const params = new URLSearchParams({
        page: String(page),
        q: currentQuery,
        classification: currentClassification,
      });
      const response = await fetch(`/api/history?${params.toString()}`);
      const data = await response.json();
      if (!response.ok) {
        showAlert(data.error || "Failed to load history.", "error");
        return;
      }

      currentPage = data.page;
      totalPages = data.total_pages;

      summaryEl.textContent =
        data.total === 1 ? "1 lookup recorded" : `${data.total} lookups recorded`;
      pageIndicator.textContent = `Page ${currentPage} of ${totalPages}`;
      prevBtn.disabled = currentPage <= 1;
      nextBtn.disabled = currentPage >= totalPages;

      renderRows(data.items);
    } catch (_err) {
      showAlert("Network error while loading lookup history.", "error");
    }
  }

  async function performDeleteAll() {
    clearAlert();
    try {
      const response = await fetch("/api/history", { method: "DELETE" });
      const data = await response.json();
      if (!response.ok) {
        showAlert(data.error || "Failed to delete history.", "error");
        return;
      }
      showAlert(data.message || "History cleared.", "success");
      currentPage = 1;
      await loadHistory(1);
    } catch (_err) {
      showAlert("Network error while clearing history.", "error");
    }
  }

  searchForm.addEventListener("submit", function (event) {
    event.preventDefault();
    currentQuery = searchInput.value.trim();
    loadHistory(1);
  });

  clearSearchBtn.addEventListener("click", function () {
    searchInput.value = "";
    currentQuery = "";
    currentClassification = "";
    classificationFilter.value = "";
    loadHistory(1);
  });

  classificationFilter.addEventListener("change", function () {
    currentClassification = classificationFilter.value;
    loadHistory(1);
  });

  prevBtn.addEventListener("click", function () {
    if (currentPage > 1) {
      loadHistory(currentPage - 1);
    }
  });

  nextBtn.addEventListener("click", function () {
    if (currentPage < totalPages) {
      loadHistory(currentPage + 1);
    }
  });

  deleteAllBtn.addEventListener("click", function () {
    if (typeof dialog.showModal === "function") {
      dialog.showModal();
    } else if (window.confirm("Delete all stored lookup history?")) {
      performDeleteAll();
    }
  });

  cancelDeleteBtn.addEventListener("click", function () {
    dialog.close();
  });

  confirmDeleteBtn.addEventListener("click", async function () {
    dialog.close();
    await performDeleteAll();
  });

  loadHistory(1);
})();
