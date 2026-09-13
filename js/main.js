import { fetchReports } from "./fetchReports.js";
import { parseReports } from "./parseReports.js";
import { renderProjectAccordion } from "./components/table.js";
import { renderFilterBar, initSeverityFilter } from "./components/filterBar.js";

/**
 * Main entry point.
 * Fetches reports, parses them, and renders the dashboard UI.
 */
async function init() {
  const appContainer = document.getElementById("app");

  try {
    // Show loading state
    appContainer.innerHTML =
      '<p class="loading">Loading vulnerability reports…</p>';

    // 1. Fetch (modules that fail to load are reported, not fatal)
    const { reports: rawReports, failed } = await fetchReports();

    // 2. Parse
    const projects = parseReports(rawReports);

    // 3. Render
    const accordionItems = projects
      .map((project) => renderProjectAccordion(project))
      .join("");

    appContainer.innerHTML = `
      <div class="dashboard-header">
        <h1 class="dashboard-title">OpenMRS Dependency Vulnerability Report</h1>
        <span class="title-accent"></span>
        <p class="dashboard-subtitle">A summary of known security vulnerabilities detected across OpenMRS modules by automated dependency scanning. Each module lists its vulnerable dependencies, severity levels, and recommended fix versions to help maintainers prioritize upgrades.</p>
      </div>
      ${renderFilterBar()}
      ${renderLoadWarning(failed)}
      <cds-accordion alignment="start" class="project-accordion">
        ${accordionItems}
      </cds-accordion>
    `;

    // 4. Activate the global severity filter
    initSeverityFilter(appContainer);
  } catch (error) {
    console.error("Failed to load vulnerability reports:", error);
    appContainer.innerHTML = `
      <p class="error">Failed to load vulnerability reports. Check the console for details.</p>
    `;
  }
}

/**
 * Note the modules whose reports could not be loaded, so a partial dashboard
 * is never mistaken for a complete one.
 */
function renderLoadWarning(failed) {
  if (!failed || failed.length === 0) return "";
  const noun = failed.length === 1 ? "module report" : "module reports";
  return `
    <p class="load-warning">
      ${failed.length} ${noun} could not be loaded and ${failed.length === 1 ? "is" : "are"} not included below.
    </p>
  `;
}

// Run on DOM ready
document.addEventListener("DOMContentLoaded", init);
