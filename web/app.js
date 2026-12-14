"use strict";

(() => {
  const form = document.getElementById("recon-form");
  const target = document.getElementById("target");
  const dnsOption = document.getElementById("dns-option");
  const whoisOption = document.getElementById("whois-option");
  const runButton = document.getElementById("run-button");
  const runLabel = document.getElementById("run-label");
  const clearButton = document.getElementById("clear-button");
  const runStatus = document.getElementById("run-status");
  const requestError = document.getElementById("request-error");
  const jsonButton = document.getElementById("download-json");
  const markdownButton = document.getElementById("download-markdown");
  const serverStatus = document.getElementById("server-status");
  const serverLabel = document.getElementById("server-label");
  let busy = false;
  let currentResult = null;

  const cards = Object.fromEntries(["dns", "whois"].map((name) => [name, {
    card: document.getElementById(`${name}-card`),
    badge: document.getElementById(`${name}-badge`),
    empty: document.getElementById(`${name}-empty`),
    output: document.getElementById(`${name}-output`),
  }]));

  function setStatus(message, state = "") {
    runStatus.textContent = message;
    runStatus.dataset.state = state;
  }

  function updateControls() {
    target.disabled = busy;
    dnsOption.disabled = busy;
    whoisOption.disabled = busy;
    clearButton.disabled = busy;
    runButton.disabled = busy || (!dnsOption.checked && !whoisOption.checked);
    jsonButton.disabled = busy || currentResult === null;
    markdownButton.disabled = busy || currentResult === null;
    form.setAttribute("aria-busy", String(busy));
    form.classList.toggle("is-running", busy);
    runLabel.textContent = busy ? "Running lookups…" : "Run reconnaissance";
  }

  function clearError() {
    requestError.hidden = true;
    requestError.textContent = "";
  }

  function resetCard(name, state = "ready") {
    const card = cards[name];
    card.card.dataset.state = state;
    card.badge.textContent = state === "running" ? "Running" : state === "skipped" ? "Not selected" : "Ready";
    card.output.hidden = true;
    card.output.textContent = "";
    card.empty.hidden = false;
    card.empty.querySelector("p").textContent = state === "running"
      ? `${name.toUpperCase()} lookup in progress…`
      : state === "skipped"
        ? `${name.toUpperCase()} lookup was not selected.`
        : `${name.toUpperCase()} results will appear here.`;
    card.empty.querySelector("span:last-child").textContent = state === "running"
      ? "Waiting for a response from the server."
      : state === "skipped"
        ? "Select this lookup to include it in your next run."
        : name === "dns"
          ? "Run a lookup to resolve this domain."
          : "Run a lookup to retrieve registration details.";
  }

  function renderCard(name, result) {
    const card = cards[name];
    if (result.status === "skipped") {
      resetCard(name, "skipped");
      card.badge.textContent = "Skipped";
      card.empty.querySelector("p").textContent = `${name.toUpperCase()} lookup was skipped.`;
      card.empty.querySelector("span:last-child").textContent = "No lookup was performed for this request.";
      if (result.result) {
        card.empty.hidden = true;
        card.output.hidden = false;
        card.output.textContent = result.result;
      }
      return;
    }
    card.card.dataset.state = result.status;
    card.badge.textContent = result.status === "ok" ? "Complete" : "Lookup failed";
    card.empty.hidden = true;
    card.output.hidden = false;
    card.output.textContent = result.result || (result.status === "ok" ? "The lookup returned no output." : "The lookup failed without an error message.");
  }

  function invalidateResult() {
    const hadResult = currentResult !== null;
    currentResult = null;
    clearError();
    if (!dnsOption.checked && !whoisOption.checked) {
      setStatus("Select at least one lookup to continue.");
    } else if (hadResult || Object.values(cards).some((card) => !card.output.hidden)) {
      setStatus("Your inputs changed. Run reconnaissance again to refresh results and downloads.");
    } else {
      setStatus("Ready when you are. Enter a domain and choose your lookups.");
    }
    updateControls();
  }

  function isReconResult(value) {
    return value && typeof value.target === "string" && typeof value.generated_at === "string"
      && typeof value.markdown === "string"
      && ["dns", "whois"].every((name) => value[name]
        && ["ok", "error", "skipped"].includes(value[name].status)
        && typeof value[name].result === "string");
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy || (!dnsOption.checked && !whoisOption.checked)) return;
    const hostname = target.value.trim();
    if (!hostname) {
      target.setCustomValidity("Enter a domain or hostname.");
      target.reportValidity();
      return;
    }
    target.value = hostname;
    currentResult = null;
    busy = true;
    clearError();
    updateControls();
    resetCard("dns", dnsOption.checked ? "running" : "skipped");
    resetCard("whois", whoisOption.checked ? "running" : "skipped");
    setStatus(`Running reconnaissance for ${hostname}. WHOIS responses may take a little longer.`);

    try {
      const response = await fetch("/api/recon", {
        method: "POST",
        headers: { "Content-Type": "application/json", "Accept": "application/json" },
        body: JSON.stringify({ target: hostname, dns: dnsOption.checked, whois: whoisOption.checked }),
      });
      let data;
      try {
        data = await response.json();
      } catch {
        throw new Error(`The server returned an unreadable response (HTTP ${response.status}).`);
      }
      if (!response.ok) throw new Error(typeof data.error === "string" ? data.error : `The request failed (HTTP ${response.status}).`);
      if (!isReconResult(data)) throw new Error("The server returned an unexpected response. Please try again.");
      currentResult = data;
      renderCard("dns", data.dns);
      renderCard("whois", data.whois);
      const failures = [data.dns, data.whois].filter((result) => result.status === "error").length;
      const timestamp = new Date(data.generated_at);
      const timeLabel = Number.isNaN(timestamp.getTime()) ? "" : ` · ${timestamp.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
      setStatus(failures
        ? `${data.target} · Finished with ${failures} failed ${failures === 1 ? "lookup" : "lookups"}. Details are shown below${timeLabel}.`
        : `${data.target} · Reconnaissance complete${timeLabel}.`, failures ? "error" : "ok");
      serverStatus.dataset.state = "ok";
      serverLabel.textContent = "Local server connected";
    } catch (error) {
      for (const name of ["dns", "whois"]) {
        if (cards[name].card.dataset.state === "running") {
          resetCard(name);
          cards[name].badge.textContent = "No result";
        }
      }
      requestError.textContent = error instanceof TypeError
        ? "Could not reach the ScopeTrail server. Check that it is running at http://127.0.0.1:8003, then try again."
        : error.message || "The lookup request failed. Please try again.";
      requestError.hidden = false;
      setStatus("The request could not be completed. No results are available for this run.", "error");
    } finally {
      busy = false;
      updateControls();
    }
  });

  target.addEventListener("input", () => {
    target.setCustomValidity("");
    invalidateResult();
  });
  dnsOption.addEventListener("change", invalidateResult);
  whoisOption.addEventListener("change", invalidateResult);

  clearButton.addEventListener("click", () => {
    if (busy) return;
    form.reset();
    target.setCustomValidity("");
    currentResult = null;
    clearError();
    resetCard("dns");
    resetCard("whois");
    setStatus("Ready when you are. Enter a domain and choose your lookups.");
    updateControls();
    target.focus();
  });

  function download(format) {
    if (busy || currentResult === null) return;
    const contents = format === "json" ? JSON.stringify(currentResult, null, 2) : currentResult.markdown;
    const type = format === "json" ? "application/json;charset=utf-8" : "text/markdown;charset=utf-8";
    const blobUrl = URL.createObjectURL(new Blob([contents], { type }));
    const link = document.createElement("a");
    link.href = blobUrl;
    const safeTarget = currentResult.target.replace(/[^a-zA-Z0-9._-]/g, "_");
    link.download = `scopetrail-${safeTarget}.${format === "json" ? "json" : "md"}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(blobUrl), 1000);
  }

  jsonButton.addEventListener("click", () => download("json"));
  markdownButton.addEventListener("click", () => download("markdown"));

  async function checkHealth() {
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 5000);
    try {
      const response = await fetch("/api/health", { signal: controller.signal, cache: "no-store" });
      const data = await response.json();
      if (!response.ok || data.status !== "ok" || data.app !== "scopetrail") throw new Error("Unavailable");
      serverStatus.dataset.state = "ok";
      serverLabel.textContent = "Local server connected";
    } catch {
      serverStatus.dataset.state = "error";
      serverLabel.textContent = "Server unavailable";
    } finally {
      window.clearTimeout(timeout);
    }
  }

  updateControls();
  checkHealth();
})();
