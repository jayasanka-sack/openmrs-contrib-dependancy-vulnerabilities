import { fetchReports } from "./fetchReports.js";
import { parseReports } from "./parseReports.js";
import { renderProjectAccordion } from "./components/table.js";

/**
 * Main entry point.
 * Fetches reports, parses them, and renders the dashboard UI.
 */
async function init() {
  const appContainer = document.getElementById("app");

  try {
    appContainer.innerHTML =
      '<p class="loading">Loading vulnerability reports…</p>';

    const rawReports = await fetchReports();
    const projects = parseReports(rawReports);

    // Header
    appContainer.innerHTML = `
      <div class="dashboard-header">
        <h1 class="dashboard-title">OpenMRS Dependency Vulnerability Report</h1>
        <span class="title-accent"></span>
        <p class="dashboard-subtitle">
          A summary of known security vulnerabilities detected across OpenMRS modules.
        </p>
      </div>
    `;

    const accordion = document.createElement("cds-accordion");
    accordion.setAttribute("alignment", "start");
    accordion.className = "project-accordion";

    for (const project of projects) {
      try {
        const section = buildProjectSection(project);
        accordion.appendChild(section);
      } catch (err) {
        console.error("Error rendering project:", project.projectName, err);
        accordion.appendChild(buildErrorSection(project.projectName));
      }
    }

    appContainer.appendChild(accordion);
  } catch (error) {
    console.error("Failed to load vulnerability reports:", error);
    appContainer.innerHTML = `
      <p class="error">Failed to load vulnerability reports. Check console.</p>
    `;
  }
}

function buildProjectSection(project) {
  const { projectName, scanDate, summary, dependencies } = project;

  // Get original accordion HTML
  const accordionHTML = renderProjectAccordion(project);

  const wrapper = document.createElement("div");
  wrapper.innerHTML = accordionHTML;

  const accordionItem = wrapper.firstElementChild;

  const meta = document.createElement("div");
  meta.className = "project-meta";

  if (scanDate) {
    meta.innerHTML = `Last scanned: <strong>${formatDate(scanDate)}</strong>`;
  } else {
    meta.innerHTML = `Scan date unavailable`;
  }

  const summaryBar = buildSummaryBar(summary, dependencies.length);

  const heading = accordionItem.querySelector(".cds--accordion__heading");

  if (heading) {
    heading.appendChild(meta);
  }

  const content = accordionItem.querySelector(".cds--accordion__content");

  if (content) {
    content.prepend(summaryBar);
  }

  return accordionItem;
}

function buildSummaryBar(summary, total) {
  const bar = document.createElement("div");
  bar.className = "summary-bar";

  const levels = [
    { key: "CRITICAL", label: "Critical", className: "pill--critical" },
    { key: "HIGH", label: "High", className: "pill--high" },
    { key: "MEDIUM", label: "Medium", className: "pill--medium" },
    { key: "LOW", label: "Low", className: "pill--low" },
  ];

  for (const { key, label, className } of levels) {
    const pill = document.createElement("span");
    pill.className = `summary-pill ${className}`;
    pill.textContent = `${label}: ${summary[key]}`;
    bar.appendChild(pill);
  }

  // Total
  const totalPill = document.createElement("span");
  totalPill.className = "summary-pill pill--total";
  totalPill.textContent = `Total affected: ${total}`;
  bar.appendChild(totalPill);

  return bar;
}

function buildErrorSection(name) {
  const div = document.createElement("div");
  div.className = "project-error";
  div.textContent = `⚠️ Could not load report for: ${name}`;
  return div;
}

function formatDate(dateStr) {
  try {
    const d = new Date(dateStr);
    if (isNaN(d.getTime())) return dateStr;

    return d.toLocaleString("en-US", {
      year: "numeric",
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
      timeZoneName: "short",
    });
  } catch {
    return dateStr;
  }
}


// Run on DOM ready
document.addEventListener("DOMContentLoaded", init);
