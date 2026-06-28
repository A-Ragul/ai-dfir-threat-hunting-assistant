const indicatorInput = document.getElementById("indicatorInput");
const inputHint = document.getElementById("inputHint");
const triageBtn = document.getElementById("triageBtn");
const btnLabel = document.getElementById("btnLabel");

const scanPanel = document.getElementById("scanPanel");
const resultsPanel = document.getElementById("resultsPanel");
const errorPanel = document.getElementById("errorPanel");
const errorText = document.getElementById("errorText");

const severityBadge = document.getElementById("severityBadge");
const classificationText = document.getElementById("classificationText");
const summaryText = document.getElementById("summaryText");
const confidenceFill = document.getElementById("confidenceFill");
const confidenceValue = document.getElementById("confidenceValue");
const actionsList = document.getElementById("actionsList");
const vtContent = document.getElementById("vtContent");
const abuseContent = document.getElementById("abuseContent");

// ---------------------------------------------------------
// Live indicator-type detection as the analyst types
// ---------------------------------------------------------
function detectType(value) {
  const ip = /^(\d{1,3}\.){3}\d{1,3}$/;
  const hash = /^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/;
  const domain = /^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$/;

  if (ip.test(value)) return "IP ADDRESS";
  if (hash.test(value)) return "FILE HASH";
  if (domain.test(value)) return "DOMAIN";
  return null;
}

indicatorInput.addEventListener("input", () => {
  const value = indicatorInput.value.trim();
  const type = detectType(value);
  if (!value) {
    inputHint.textContent = "Detected type will appear here once you start typing.";
  } else if (type) {
    inputHint.textContent = `Detected type: ${type}`;
  } else {
    inputHint.textContent = "Type not recognized yet — keep typing or check formatting.";
  }
});

indicatorInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") runTriage();
});

triageBtn.addEventListener("click", runTriage);

// ---------------------------------------------------------
// Run the triage request against the Flask backend
// ---------------------------------------------------------
async function runTriage() {
  const indicator = indicatorInput.value.trim();
  if (!indicator) return;

  resultsPanel.hidden = true;
  errorPanel.hidden = true;
  scanPanel.hidden = false;
  triageBtn.disabled = true;
  btnLabel.textContent = "SCANNING...";

  try {
    const res = await fetch("/api/triage", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ indicator }),
    });

    const data = await res.json();
    scanPanel.hidden = true;

    if (!res.ok) {
      showError(data.error || "Something went wrong.");
      return;
    }

    renderResults(data);
  } catch (err) {
    scanPanel.hidden = true;
    showError("Could not reach the backend. Is the Flask server running?");
  } finally {
    triageBtn.disabled = false;
    btnLabel.textContent = "RUN TRIAGE";
  }
}

function showError(message) {
  errorText.textContent = message;
  errorPanel.hidden = false;
}

// ---------------------------------------------------------
// Render the AI verdict + intel cards
// ---------------------------------------------------------
function renderResults(data) {
  const ai = data.ai_analysis || {};

  severityBadge.textContent = ai.severity || "Unknown";
  severityBadge.className = "severity-badge severity-" + (ai.severity || "Unknown");

  classificationText.textContent = ai.classification || "Unknown";
  summaryText.textContent = ai.summary || "No summary available.";

  const confidence = ai.confidence_percent || 0;
  confidenceFill.style.width = confidence + "%";
  confidenceValue.textContent = confidence + "%";

  actionsList.innerHTML = "";
  (ai.recommended_actions || []).forEach((action) => {
    const li = document.createElement("li");
    li.textContent = action;
    actionsList.appendChild(li);
  });

  vtContent.innerHTML = renderIntelRows(data.virustotal);
  abuseContent.innerHTML = renderIntelRows(data.abuseipdb);

  resultsPanel.hidden = false;
}

function renderIntelRows(obj) {
  if (!obj) return "<p>No data available.</p>";
  if (obj.error) return `<p>${obj.error}</p>`;
  if (obj.note) return `<p>${obj.note}</p>`;

  return Object.entries(obj)
    .map(
      ([key, value]) =>
        `<div class="intel-row"><span>${formatKey(key)}</span><span>${value}</span></div>`
    )
    .join("");
}

function formatKey(key) {
  return key.replace(/_/g, " ").toUpperCase();
}
