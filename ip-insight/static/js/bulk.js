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
    alertBox.textContent = message;
    alertBox.className = "alert alert-error";
    alertBox.classList.remove("hidden");
  }
  function clearError() { alertBox.textContent = ""; alertBox.classList.add("hidden"); }
  function setFile(file) {
    selectedFile = file || null;
    selectedName.textContent = file ? `${file.name} (${file.size} bytes)` : "No file selected (try sample/sample_access.log)";
    submitBtn.disabled = !file;
  }

  function renderRows(results) {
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
    resultsSection.classList.remove("hidden");
    document.getElementById("bulk-total-pill").textContent=`Total: ${data.total_found||activeResults.length}`;
    document.getElementById("bulk-success-pill").textContent=`Succeeded: ${data.succeeded||0}`;
    document.getElementById("bulk-failed-pill").textContent=`Failed: ${data.failed||0}`;
    document.getElementById("bulk-cached-pill").textContent=`Cached: ${data.cached_hits||0}`;
    renderRows(activeResults);
    csvLink.href=`/api/export?type=bulk&format=csv&batch_id=${encodeURIComponent(activeJobId)}`;
    jsonLink.href=`/api/export?type=bulk&format=json&batch_id=${encodeURIComponent(activeJobId)}`;
    geoLink.href=`/api/bulk/${encodeURIComponent(activeJobId)}/geojson`;
    if(window.BulkMap) window.BulkMap.init(activeJobId,activeResults);
  }

  async function pollJob(jobId) {
    while(true) {
      const response=await fetch(`/api/bulk/${encodeURIComponent(jobId)}`);
      const data=await response.json();
      if(!response.ok) throw new Error(data.error||"Failed to read bulk job.");
      const done=data.progress.done,total=data.progress.total;
      progress.max=Math.max(total,1); progress.value=done;
      progressText.textContent=`Processing bulk IPs: ${done}/${total}`;
      if(data.status==="done"){activeJobId=jobId;renderResults(data);break;}
      if(data.status==="failed") throw new Error(data.error||"Bulk job failed.");
      await new Promise(resolve=>setTimeout(resolve,800));
    }
  }

  fileInput.addEventListener("change",()=>{clearError();setFile(fileInput.files[0]);});
  dropzone.addEventListener("dragover",e=>{e.preventDefault();dropzone.classList.add("drag-over");});
  dropzone.addEventListener("dragleave",()=>dropzone.classList.remove("drag-over"));
  dropzone.addEventListener("drop",e=>{e.preventDefault();dropzone.classList.remove("drag-over");clearError();if(e.dataTransfer?.files.length)setFile(e.dataTransfer.files[0]);});
  form.addEventListener("submit",async e=>{
    e.preventDefault();
    if(!selectedFile){showError("Please select a .txt, .csv, or .log file first.");return;}
    clearError();submitBtn.disabled=true;loadingBox.classList.remove("hidden");progress.value=0;progress.max=1;
    const formData=new FormData();formData.append("file",selectedFile);
    try{
      const response=await fetch("/api/bulk",{method:"POST",body:formData});
      const data=await response.json();
      if(!response.ok){showError(data.error||"Bulk upload failed.");return;}
      await pollJob(data.job_id);
    }catch(err){showError(err.message||"Network error while processing bulk upload.");}
    finally{submitBtn.disabled=false;loadingBox.classList.add("hidden");}
  });
})();
