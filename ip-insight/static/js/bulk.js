/* Bulk IP upload, background job polling, and table rendering */
(function () {
  const form = document.getElementById("bulk-form");
  const fileInput = document.getElementById("bulk-file-input");
  const dropzone = document.getElementById("bulk-dropzone");
  const selectedName = document.getElementById("selected-file-name");
  const submitBtn = document.getElementById("bulk-submit-btn");
  const alertBox = document.getElementById("bulk-alert");
  const loadingBox = document.getElementById("bulk-loading");
  const progress = document.getElementById("bulk-progress");
  const progressText = document.getElementById("bulk-progress-text");
  const resultsSection = document.getElementById("bulk-results-section");
  const tbody = document.getElementById("bulk-tbody");
  const csvLink = document.getElementById("bulk-export-csv");
  const jsonLink = document.getElementById("bulk-export-json");
  const geoLink = document.getElementById("bulk-export-geojson");
  let selectedFile = null;
  let activeResults = [];
  let activeJobId = null;

  function showError(message) {
    if (!alertBox) return;
    alertBox.textContent = message;
    alertBox.className = "alert alert-error";
    alertBox.classList.remove("hidden");
  }
  function clearError() { if (alertBox) { alertBox.textContent = ""; alertBox.classList.add("hidden"); } }
  function setFile(file) {
    selectedFile = file || null;
    if (selectedName) selectedName.textContent = file ? `${file.name} (${file.size} bytes)` : "No file selected (try sample/sample_access.log)";
    if (submitBtn) submitBtn.disabled = !file;
  }

  function renderRows(results) {
    if (!tbody) return;
    const fragment = document.createDocumentFragment();
    results.forEach((item, idx) => {
      const tr=document.createElement("tr");
      tr.dataset.ip=item.ip||"";
      const cells=[
        idx+1,
        item.ip||"—",
        item.success?(item.cached?"Cached":"OK"):"Failed",
        [item.city,item.country].filter(Boolean).join(", ")||"—",
        item.isp||"—",
        item.asn||"—",
        item.anonymity?.provider||"Unknown",
      ];
      cells.forEach((value,i)=>{
        const td=document.createElement("td");
        if(i===1 && item.success){const a=document.createElement("a");a.className="ip-link";a.href=`/?ip=${encodeURIComponent(item.ip)}`;a.textContent=value;td.appendChild(a);}
        else td.textContent=String(value);
        tr.appendChild(td);
      });
      fragment.appendChild(tr);
    });
    tbody.replaceChildren(fragment);
  }

  function renderResults(data) {
    activeResults=data.results||[];
    if (!resultsSection) return;
    resultsSection.classList.remove("hidden");
    const totalPill=document.getElementById("bulk-total-pill");
    const successPill=document.getElementById("bulk-success-pill");
    const failedPill=document.getElementById("bulk-failed-pill");
    const cachedPill=document.getElementById("bulk-cached-pill");
    if (totalPill) totalPill.textContent=`Total: ${data.total_found||activeResults.length}`;
    if (successPill) successPill.textContent=`Succeeded: ${data.succeeded||0}`;
    if (failedPill) failedPill.textContent=`Failed: ${data.failed||0}`;
    if (cachedPill) cachedPill.textContent=`Cached: ${data.cached_hits||0}`;
    renderRows(activeResults);
    if (csvLink) csvLink.href=`/api/export?type=bulk&format=csv&batch_id=${encodeURIComponent(activeJobId)}`;
    if (jsonLink) jsonLink.href=`/api/export?type=bulk&format=json&batch_id=${encodeURIComponent(activeJobId)}`;
    if (geoLink) geoLink.href=`/api/bulk/${encodeURIComponent(activeJobId)}/geojson`;
    if(window.BulkMap) window.BulkMap.init(activeJobId,activeResults);
  }

  async function pollJob(jobId) {
    while(true) {
      const response=await fetch(`/api/bulk/${encodeURIComponent(jobId)}`);
      const data=await response.json();
      if(!response.ok) throw new Error(data.error||"Failed to read bulk job.");
      const done=data.progress.done,total=data.progress.total;
      if (progress) { progress.max=Math.max(total,1); progress.value=done; }
      if (progressText) progressText.textContent=`Processing bulk IPs: ${done}/${total}`;
      if(data.status==="done"){activeJobId=jobId;renderResults(data);break;}
      if(data.status==="failed") throw new Error(data.error||"Bulk job failed.");
      await new Promise(resolve=>setTimeout(resolve,800));
    }
  }

  if (fileInput) fileInput.addEventListener("change",()=>{clearError();setFile(fileInput.files[0]);});
  if (dropzone) dropzone.addEventListener("dragover",e=>{e.preventDefault();dropzone.classList.add("drag-over");});
  if (dropzone) dropzone.addEventListener("dragleave",()=>dropzone.classList.remove("drag-over"));
  if (dropzone) dropzone.addEventListener("drop",e=>{e.preventDefault();dropzone.classList.remove("drag-over");clearError();if(e.dataTransfer?.files.length)setFile(e.dataTransfer.files[0]);});
  if (form) form.addEventListener("submit",async e=>{
    e.preventDefault();
    if(!selectedFile){showError("Please select a .txt, .csv, or .log file first.");return;}
    clearError();
    if (submitBtn) submitBtn.disabled=true;
    if (loadingBox) loadingBox.classList.remove("hidden");
    if (progress) { progress.value=0; progress.max=1; }
    const formData=new FormData();formData.append("file",selectedFile);
    try{
      const response=await fetch("/api/bulk",{method:"POST",body:formData});
      const data=await response.json();
      if(!response.ok){showError(data.error||"Bulk upload failed.");return;}
      await pollJob(data.job_id);
    }catch(err){showError(err.message||"Network error while processing bulk upload.");}
    finally{
      if (submitBtn) submitBtn.disabled=false;
      if (loadingBox) loadingBox.classList.add("hidden");
    }
  });
})();
