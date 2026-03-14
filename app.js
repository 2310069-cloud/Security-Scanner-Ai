/**
 * app.js  –  SecureScan AI
 * ────────────────────────────────────────────────────────────
 * Handles: scan form, progress animation, fetch /scan API,
 *          expandable "How to Fix" panels, risk filter bar.
 */

// ── Scan step config ─────────────────────────────────────────
const SCAN_STEPS = [
  { id: "step-headers", label: "Scanning HTTP security headers…" },
  { id: "step-xss",     label: "Probing for XSS vulnerabilities…" },
  { id: "step-sqli",    label: "Testing SQL injection indicators…" },
  { id: "step-ports",   label: "Scanning for exposed ports…" },
];
const STEP_MS = 1100; // ms per animated step

// ── Tiny DOM helpers ─────────────────────────────────────────
const $   = (id) => document.getElementById(id);
const show = (id) => $(id)?.classList.remove("hidden");
const hide = (id) => $(id)?.classList.add("hidden");

// Keep all rendered cards for filtering
let allCards = [];
let currentFilter = "all";

// ── Entry point ──────────────────────────────────────────────
async function startScan() {
  const input = $("url-input");
  const rawUrl = input.value.trim();

  if (!rawUrl) {
    showError("Please enter a URL to scan (e.g. https://example.com).");
    return;
  }

  // Basic URL sanity check
  const url = rawUrl.startsWith("http://") || rawUrl.startsWith("https://")
    ? rawUrl
    : "https://" + rawUrl;

  // Reset previous results
  hide("results-section");
  hide("error-toast");
  $("findings-list").innerHTML = "";
  allCards = [];
  currentFilter = "all";
  resetFilterButtons();

  // Lock UI
  const btn = $("scan-btn");
  btn.disabled = true;
  btn.querySelector(".btn-text").textContent = "Scanning…";
  input.disabled = true;

  // Show progress
  show("progress-container");
  resetProgress();

  // Run animation + actual API call in parallel
  const [report] = await Promise.all([
    fetchScan(url),
    animateProgress(),
  ]);

  // Unlock UI
  btn.disabled = false;
  btn.querySelector(".btn-text").textContent = "Scan Now";
  input.disabled = false;
  hide("progress-container");

  if (report?.error) {
    showError(report.error);
    return;
  }

  renderReport(report);
}

// ── API call ─────────────────────────────────────────────────
async function fetchScan(url) {
  try {
    const res = await fetch("/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      return { error: err.error || `Server error (${res.status})` };
    }
    return await res.json();
  } catch (e) {
    return { error: "Network error — could not reach the scanner API. Is the server running?" };
  }
}

// ── Progress animation ───────────────────────────────────────
async function animateProgress() {
  const bar  = $("progress-bar");
  const pct  = $("progress-pct");
  const lbl  = $("progress-label-text");
  const pctPerStep = 100 / SCAN_STEPS.length;

  for (let i = 0; i < SCAN_STEPS.length; i++) {
    const s = SCAN_STEPS[i];
    if (i > 0) {
      const prev = $(SCAN_STEPS[i - 1].id);
      prev?.classList.remove("active");
      prev?.classList.add("done");
    }
    $(s.id)?.classList.add("active");
    lbl.textContent = s.label;

    const from = pctPerStep * i;
    const to   = pctPerStep * (i + 1);
    await tweenProgress(bar, pct, from, to, STEP_MS);
  }

  // Finish all
  SCAN_STEPS.forEach(s => {
    const el = $(s.id);
    el?.classList.remove("active");
    el?.classList.add("done");
  });
  lbl.textContent = "Compiling report…";
  await sleep(350);
}

function tweenProgress(bar, pctEl, from, to, ms) {
  return new Promise(resolve => {
    const start = performance.now();
    const tick = (now) => {
      const t = Math.min((now - start) / ms, 1);
      const ease = 1 - Math.pow(1 - t, 3); // ease-out cubic
      const v = from + (to - from) * ease;
      bar.style.width = v.toFixed(2) + "%";
      bar.parentElement?.setAttribute("aria-valuenow", Math.round(v));
      pctEl.textContent = Math.round(v) + "%";
      t < 1 ? requestAnimationFrame(tick) : resolve();
    };
    requestAnimationFrame(tick);
  });
}

function resetProgress() {
  const bar = $("progress-bar");
  if (bar) { bar.style.width = "0%"; bar.parentElement?.setAttribute("aria-valuenow", 0); }
  const pct = $("progress-pct"); if (pct) pct.textContent = "0%";
  const lbl = $("progress-label-text"); if (lbl) lbl.textContent = "Initialising scanners…";
  SCAN_STEPS.forEach(s => {
    const el = $(s.id);
    el?.classList.remove("active", "done");
  });
}

const sleep = (ms) => new Promise(r => setTimeout(r, ms));

// ── Render report ────────────────────────────────────────────
function renderReport(report) {
  // Summary
  $("summary-url").textContent  = report.url;
  $("summary-time").textContent = "Scanned at " + report.scanned_at;
  $("count-high").textContent   = report.summary.high;
  $("count-medium").textContent = report.summary.medium;
  $("count-low").textContent    = report.summary.low;
  $("count-total").textContent  = report.summary.total;

  // Overall badge
  const badge = $("overall-badge");
  const risk  = report.overall_risk;
  badge.textContent = "● " + risk + " Risk";
  badge.className   = "overall-badge badge-" + risk.toLowerCase();

  // Render finding cards
  const list = $("findings-list");
  list.innerHTML = "";
  allCards = [];

  report.findings.forEach((f, idx) => {
    const card = buildCard(f, idx);
    list.appendChild(card);
    allCards.push({ el: card, risk: f.risk.toLowerCase() });
  });

  show("results-section");
  setTimeout(() => {
    $("results-section").scrollIntoView({ behavior: "smooth", block: "start" });
  }, 80);
}

// ── Build a single finding card ───────────────────────────────
function buildCard(finding, idx) {
  const riskLower = finding.risk.toLowerCase();
  const panelId   = `fix-panel-${idx}`;
  const toggleId  = `fix-toggle-${idx}`;

  const card = document.createElement("article");
  card.className = `finding-card risk-${riskLower}`;
  card.style.animationDelay = Math.min(idx * 55, 400) + "ms";
  card.setAttribute("role", "listitem");
  card.setAttribute("aria-label", escAttr(finding.description));

  card.innerHTML = `
    <div class="card-inner">
      <div class="card-stripe" aria-hidden="true"></div>
      <div class="card-body">
        <div class="card-head">
          <span class="card-category">${esc(finding.category)}</span>
          <span class="risk-pill ${riskLower}" role="img" aria-label="${esc(finding.risk)} risk">${esc(finding.risk)}</span>
        </div>
        <div class="card-title">${esc(finding.description)}</div>
        <div class="card-detail">${esc(finding.details)}</div>
        ${finding.remediation ? `
        <button
          id="${toggleId}"
          class="fix-toggle"
          aria-expanded="false"
          aria-controls="${panelId}"
          onclick="toggleFix('${panelId}', '${toggleId}')"
        >
          <span aria-hidden="true">🔧</span>
          How to Fix
          <em class="toggle-arrow" aria-hidden="true">›</em>
        </button>
        <div id="${panelId}" class="fix-panel" role="region" aria-label="Fix instructions" aria-hidden="true">
          <div class="fix-content">
            <div class="fix-label">
              <span aria-hidden="true">⚙️</span> Fix Instructions
            </div>
            <p class="fix-text">${esc(finding.remediation)}</p>
          </div>
        </div>
        ` : ""}
      </div>
    </div>
  `;

  return card;
}

// ── Toggle fix panel ─────────────────────────────────────────
function toggleFix(panelId, toggleId) {
  const panel  = document.getElementById(panelId);
  const toggle = document.getElementById(toggleId);
  if (!panel || !toggle) return;

  const isOpen = panel.classList.contains("open");

  if (isOpen) {
    panel.classList.remove("open");
    panel.setAttribute("aria-hidden", "true");
    toggle.classList.remove("open");
    toggle.setAttribute("aria-expanded", "false");
  } else {
    panel.classList.add("open");
    panel.setAttribute("aria-hidden", "false");
    toggle.classList.add("open");
    toggle.setAttribute("aria-expanded", "true");
  }
}

// ── Filter findings by risk level ────────────────────────────
function filterFindings(level) {
  currentFilter = level;
  resetFilterButtons();
  // Mark active button
  const btn = document.querySelector(`.filter-btn[data-filter="${level}"]`);
  if (btn) btn.classList.add("active");

  allCards.forEach(({ el, risk }) => {
    if (level === "all" || risk === level) {
      el.classList.remove("filtered-out");
    } else {
      el.classList.add("filtered-out");
    }
  });
}

function resetFilterButtons() {
  document.querySelectorAll(".filter-btn").forEach(b => b.classList.remove("active"));
}

// ── Reset UI ─────────────────────────────────────────────────
function resetUI() {
  hide("results-section");
  hide("progress-container");
  hide("error-toast");
  allCards = [];
  currentFilter = "all";
  const input = $("url-input");
  if (input) { input.value = ""; input.focus(); }
  window.scrollTo({ top: 0, behavior: "smooth" });
}

// ── Error handling ────────────────────────────────────────────
function showError(msg) {
  $("error-msg").textContent = msg;
  show("error-toast");
}
function dismissError() { hide("error-toast"); }

// ── HTML escaping (prevent XSS in rendered report) ────────────
function esc(str) {
  const d = document.createElement("div");
  d.appendChild(document.createTextNode(String(str ?? "")));
  return d.innerHTML;
}
function escAttr(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;").replace(/"/g, "&quot;")
    .replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

// ── Keyboard shortcut: Enter to scan ─────────────────────────
document.addEventListener("DOMContentLoaded", () => {
  $("url-input")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") startScan();
  });
  // Pre-populate from query string for shareability
  const params = new URLSearchParams(window.location.search);
  const u = params.get("url");
  if (u && $("url-input")) $("url-input").value = u;
});
