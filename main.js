async function startScan() {
  const input = document.getElementById("urlInput");
  const errorMsg = document.getElementById("errorMsg");
  const scanBtn = document.getElementById("scanBtn");
  const loadingSection = document.getElementById("loadingSection");
  const summarySection = document.getElementById("summarySection");
  const resultsSection = document.getElementById("resultsSection");
  const resultsList = document.getElementById("resultsList");
  const targetUrl = document.getElementById("targetUrl");

  const url = input.value.trim();
  errorMsg.textContent = "";

  if (!url) {
    errorMsg.textContent = "Please enter a URL to scan.";
    return;
  }

  scanBtn.disabled = true;
  loadingSection.classList.remove("hidden");
  summarySection.classList.add("hidden");
  resultsSection.classList.add("hidden");
  resultsList.innerHTML = "";

  try {
    const response = await fetch("/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url })
    });

    if (!response.ok) throw new Error("Server error: " + response.status);
    const data = await response.json();

    document.getElementById("passCount").textContent  = data.summary.PASS  || 0;
    document.getElementById("failCount").textContent  = data.summary.FAIL  || 0;
    document.getElementById("warnCount").textContent  = data.summary.WARN  || 0;
    document.getElementById("errorCount").textContent = data.summary.ERROR || 0;
    targetUrl.textContent = data.url;

    let delay = 0;
    for (const [key, val] of Object.entries(data.results)) {
      const li = document.createElement("li");
      li.className = `result-item ${val.status}`;
      li.style.animationDelay = `${delay}ms`;
      li.innerHTML = `
        <div><span class="result-badge">${val.status}</span></div>
        <div class="result-info">
          <div class="result-name">${key}</div>
          <div class="result-desc">${val.description || ""}</div>
          <div class="result-value">${val.value || "—"}</div>
        </div>
      `;
      resultsList.appendChild(li);
      delay += 40;
    }

    summarySection.classList.remove("hidden");
    resultsSection.classList.remove("hidden");

  } catch (err) {
    errorMsg.textContent = "Scan failed: " + err.message;
  } finally {
    loadingSection.classList.add("hidden");
    scanBtn.disabled = false;
  }
}

document.getElementById("urlInput").addEventListener("keydown", e => {
  if (e.key === "Enter") startScan();
});
