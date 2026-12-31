
"use strict";

/* =========================================================
   TraceURL — Frontend application
   ========================================================= */

// API configuration
const TIMEOUT_MS = 10000;

function getScanUrl() {
  const configuredBase = window.TRACEURL_CONFIG?.apiBaseUrl;

  if (typeof configuredBase !== "string" || !configuredBase.trim()) {
    throw new Error(
      "The API URL is not configured. Set apiBaseUrl in frontend/config.js."
    );
  }

  let apiBase;

  try {
    apiBase = new URL(configuredBase.trim());
  } catch {
    throw new Error(
      "The API URL is invalid. Set apiBaseUrl in frontend/config.js to your backend origin."
    );
  }

  if (
    !["http:", "https:"].includes(apiBase.protocol) ||
    !apiBase.hostname ||
    apiBase.username ||
    apiBase.password ||
    apiBase.search ||
    apiBase.hash
  ) {
    throw new Error(
      "The API URL must be an HTTP or HTTPS backend origin without credentials, query, or fragment."
    );
  }

  return `${apiBase.href.replace(/\/+$/, "")}/api/scans`;
}

// DOM elements
const scanForm = document.getElementById("scan-form");
const urlInput = document.getElementById("url-input");
const scanButton = document.getElementById("scan-button");
const scanResult = document.getElementById("scan-result");
const pasteButton = document.getElementById("paste-button");
const clearButton = document.getElementById("clear-button");
const inputError = document.getElementById("input-error");
const announcer = document.getElementById("announcer");
const emptyTemplate = document.getElementById("empty-template");

let activeRequest = null;

/* =========================================================
   Helpers
   ========================================================= */

function el(tag, className = "", text) {
  const node = document.createElement(tag);

  if (className) {
    node.className = className;
  }

  if (text !== undefined && text !== null) {
    node.textContent = String(text);
  }

  return node;
}

function setError(message) {
  inputError.textContent = message;
  urlInput.setAttribute("aria-invalid", String(Boolean(message)));
}

function setBusy(busy) {
  scanButton.disabled = busy;
  scanButton.textContent = busy ? "Analyzing…" : "Check link";
}

function formatDate(value) {
  if (!value) return "Date unavailable";

  const date = new Date(value);

  if (Number.isNaN(date.getTime())) {
    return "Date unavailable";
  }

  return date.toLocaleString(undefined, {
    day: "2-digit",
    month: "short",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit"
  });
}

function getFindingCount(scan) {
  const count = Number(scan?.summary?.totalFindings);

  return Number.isFinite(count) && count >= 0
    ? count
    : Array.isArray(scan?.findings)
      ? scan.findings.length
      : 0;
}

/* =========================================================
   Client-side URL validation
   ========================================================= */

function validateInput(raw) {
  const text = raw.trim();

  if (!text) {
    return "Paste a link first.";
  }

  if (text.length > 2048) {
    return "The URL exceeds the maximum allowed length.";
  }

  if (/\s/.test(text)) {
    return "A web address cannot contain spaces.";
  }

  if (!/^https?:\/\//i.test(text)) {
    return "Please include http:// or https://.";
  }

  try {
    const url = new URL(text);

    if (!url.hostname) {
      return "Please enter a complete web address.";
    }

    if (url.username || url.password) {
      return "URLs containing embedded credentials are not accepted.";
    }

    if (
      url.hostname === "localhost" ||
      url.hostname.endsWith(".localhost")
    ) {
      return "Localhost addresses cannot be analyzed.";
    }

    return null;

  } catch {
    return "That doesn't look like a valid web address.";
  }
}

/* =========================================================
   URL display
   ========================================================= */

function addressBlock(scan) {
  const block = el("p", "address");

  block.append(
    el(
      "span",
      "address-label",
      "Address submitted for analysis"
    )
  );

  try {
    const url = new URL(scan.normalizedUrl);

    block.append(
      url.protocol,
      el("mark", "", url.hostname),
      `${url.port ? `:${url.port}` : ""}${url.pathname}${url.search}${url.hash}`
    );

  } catch {
    block.append(
      String(scan.normalizedUrl || scan.submittedUrl || "Unavailable")
    );
  }

  return block;
}

/* =========================================================
   Findings
   ========================================================= */

function findingRow(finding) {
  const row = el("details");
  const summary = el("summary");

  const title = el(
    "span",
    "finding-name",
    finding.name || "Unnamed finding"
  );

  const allowedSeverities = [
    "info",
    "low",
    "medium",
    "high",
    "critical"
  ];

  const rawSeverity = String(
    finding.severity || "info"
  ).toLowerCase();

  const severity = allowedSeverities.includes(rawSeverity)
    ? rawSeverity
    : "info";

  const severityLabel = el(
    "span",
    `flag severity-${severity}`,
    severity.toUpperCase()
  );

  title.append(severityLabel);

  summary.append(
    title,
    el(
      "span",
      "finding-value",
      finding.value || "Not specified"
    )
  );

  row.append(
    summary,
    el(
      "p",
      "finding-body",
      finding.detail || "No additional details available."
    )
  );

  return row;
}

/* =========================================================
   Summary
   ========================================================= */

function renderSummary(summary = {}) {
  const container = el("div", "scan-summary");

  container.append(
    el("h3", "findings-title", "Analysis overview")
  );

  const stats = el("div", "summary-stats");

  const values = [
    ["Total findings", summary.totalFindings ?? 0],
    ["Informational", summary.informational ?? 0],
    ["Low", summary.low ?? 0],
    ["Medium", summary.medium ?? 0]
  ];

  values.forEach(([label, value]) => {
    const number = Number(value);

    const safeNumber =
      Number.isFinite(number) && number >= 0
        ? number
        : 0;

    const item = el("div", "summary-item");

    item.append(
      el("span", "summary-label", label),
      el(
        "strong",
        "summary-value",
        String(safeNumber).padStart(2, "0")
      )
    );

    stats.append(item);
  });

  container.append(stats);

  return container;
}

function formatDomainValue(key, value) {
  if (key === "subdomain" && value === "") {
    return "None";
  }

  if (typeof value === "string") {
    return value.trim() ? value : "Not available";
  }

  if (typeof value === "number" && Number.isFinite(value)) {
    return String(value);
  }

  return "Not available";
}

function renderDomainAnalysis(domainAnalysis = {}) {
  const section = el("section", "technical-details");
  const titleId = "technical-details-title";
  const heading = el("h3", "findings-title", "Technical details");
  const details = el("dl", "technical-details-list");
  const properties = [
    ["hostname", "Hostname"],
    ["registeredDomain", "Registered domain"],
    ["publicSuffix", "Public suffix"],
    ["subdomain", "Subdomain"],
    ["subdomainCount", "Subdomain count"],
    ["hostType", "Host type"]
  ];

  section.setAttribute("aria-labelledby", titleId);
  heading.id = titleId;
  section.append(heading);

  properties.forEach(([key, label]) => {
    const row = el("div", "technical-detail-row");

    row.append(
      el("dt", "technical-detail-label", label),
      el(
        "dd",
        "technical-detail-value",
        formatDomainValue(key, domainAnalysis?.[key])
      )
    );

    details.append(row);
  });

  section.append(details);

  return section;
}

/* =========================================================
   Report rendering
   ========================================================= */

function renderReport(scan) {
  const report = el("div", "fade");

  const status = el("div", "status");

  status.append(
    el("p", "kicker", "URL analysis completed"),
    el("h2", "", "Address characteristics identified."),
    el(
      "p",
      "",
      `Analysis recorded on ${formatDate(scan.scannedAt)}.`
    )
  );

  report.append(
    status,
    addressBlock(scan),
    renderSummary(scan.summary || {}),
    renderDomainAnalysis(scan.domainAnalysis),
    el("h3", "findings-title", "Detailed findings")
  );

  if (
    Array.isArray(scan.findings) &&
    scan.findings.length > 0
  ) {
    scan.findings.forEach((finding) => {
      report.append(findingRow(finding));
    });

  } else {
    report.append(
      el(
        "p",
        "muted",
        "No findings were returned by the analysis engine."
      )
    );
  }

  report.append(
    el(
      "p",
      "note",
      scan.disclaimer ||
        "These are URL characteristics, not a verified security verdict."
    )
  );

  report.append(
    el(
      "p",
      "note",
      `Scan reference: ${scan.id || scan._id || "Unavailable"}`
    )
  );

  scanResult.replaceChildren(report);

  announcer.textContent =
    `Analysis completed. ${getFindingCount(scan)} findings returned.`;
}

/* =========================================================
   Empty and error states
   ========================================================= */

function renderEmpty() {
  scanResult.replaceChildren(
    emptyTemplate.content.cloneNode(true)
  );
}

function showFailure(title, message) {
  const status = el("div", "status is-error fade");

  const retry = el("button", "retry", "Try again");

  retry.type = "button";

  retry.addEventListener("click", () => {
    scanForm.requestSubmit();
  });

  status.append(
    el("h2", "", title),
    el("p", "", message),
    retry
  );

  scanResult.replaceChildren(status);

  announcer.textContent = `${title} ${message}`;
}

/* =========================================================
   Request management
   ========================================================= */

function cancelRequest() {
  if (activeRequest) {
    activeRequest.abort();
  }

  activeRequest = null;
  setBusy(false);
}

function resetReport() {
  cancelRequest();
  setError("");
  announcer.textContent = "";
  renderEmpty();
}

/* =========================================================
   Scanner action
   ========================================================= */

async function handleSubmit(event) {
  event.preventDefault();

  if (scanButton.disabled) return;

  const submittedUrl = urlInput.value.trim();

  const validationError = validateInput(submittedUrl);

  if (validationError) {
    resetReport();
    setError(validationError);
    urlInput.focus();
    return;
  }

  setError("");
  setBusy(true);

  const loading = el("div", "status");

  loading.append(
    el("p", "kicker", "TraceURL"),
    el("h2", "", "Analyzing address…"),
    el("p", "", "Inspecting URL characteristics."),
    el("div", "progress")
  );

  scanResult.replaceChildren(loading);

  announcer.textContent = "URL analysis started.";

  if (window.matchMedia("(max-width: 860px)").matches) {
    scanResult.parentElement.scrollIntoView({
      block: "start"
    });
  }

  const controller = new AbortController();

  activeRequest = controller;

  const timer = setTimeout(() => {
    controller.abort();
  }, TIMEOUT_MS);

  try {
    const response = await fetch(getScanUrl(), {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        url: submittedUrl
      }),
      signal: controller.signal
    });

    if (activeRequest !== controller) return;

    let data;

    try {
      data = await response.json();
    } catch {
      throw new Error("The server returned an invalid response.");
    }

    if (activeRequest !== controller) return;

    if (!response.ok) {
      if (response.status === 429) {
        throw new Error(
          "Too many requests. Please wait before trying again."
        );
      }

      throw new Error(
        data?.message || `Request failed (${response.status}).`
      );
    }

    if (
      !data?.success ||
      !data.scan ||
      typeof data.scan !== "object"
    ) {
      throw new Error(
        "The server returned an invalid scan response."
      );
    }

    renderReport(data.scan);

  } catch (error) {
    if (activeRequest !== controller) return;

    console.error("TraceURL scan error:", error);

    if (error.name === "AbortError") {
      showFailure(
        "Request timed out.",
        "TraceURL did not respond in time. Please try again."
      );
    } else {
      showFailure(
        "Analysis failed.",
        error.message || "Unable to complete the URL analysis."
      );
    }

  } finally {
    clearTimeout(timer);

    if (activeRequest === controller) {
      activeRequest = null;
      setBusy(false);
    }
  }
}

/* =========================================================
   Input controls
   ========================================================= */

function syncButtons() {
  clearButton.hidden = !urlInput.value;

  pasteButton.hidden =
    Boolean(urlInput.value) ||
    !navigator.clipboard?.readText;
}

function handleInput() {
  resetReport();
  syncButtons();
}

function clearAll() {
  urlInput.value = "";
  handleInput();
  urlInput.focus();
}

/* =========================================================
   Event listeners
   ========================================================= */

scanForm.addEventListener("submit", handleSubmit);

urlInput.addEventListener("input", handleInput);

urlInput.addEventListener("keydown", (event) => {
  if (event.key === "Escape") {
    clearAll();
  }
});

clearButton.addEventListener("click", clearAll);

pasteButton.addEventListener("click", async () => {
  try {
    urlInput.value = (
      await navigator.clipboard.readText()
    ).trim();

    handleInput();

  } catch {
    setError(
      "Clipboard access was blocked. Paste using your keyboard."
    );
  }

  urlInput.focus();
});

/* =========================================================
   Initialization
   ========================================================= */

renderEmpty();
syncButtons();
