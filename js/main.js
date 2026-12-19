import { fetchReports } from "./fetchReports.js";
import { parseReports } from "./parseReports.js";
import { renderProjectAccordion } from "./components/table.js";

const SEVERITIES = ["All", "Critical", "High", "Medium", "Low"];
const SEVERITY_ORDER = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  "-": 4,
};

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

    // 1. Fetch
    const rawReports = await fetchReports();

    // 2. Parse
    const projects = parseReports(rawReports);

    // 3. Render
    renderDashboard(appContainer, projects, "All");

    appContainer.addEventListener("click", (event) => {
      const filterButton = event.target.closest("[data-severity]");
      if (!filterButton) return;

      renderDashboard(appContainer, projects, filterButton.dataset.severity);
    });
  } catch (error) {
    console.error("Failed to load vulnerability reports:", error);
    appContainer.innerHTML = `
      <p class="error">Failed to load vulnerability reports. Check the console for details.</p>
    `;
  }
}

function renderDashboard(appContainer, projects, selectedSeverity) {
  const filteredProjects = filterProjects(projects, selectedSeverity);
  const accordionItems = filteredProjects
    .map((project) => renderProjectAccordion(project))
    .join("");

  appContainer.innerHTML = `
      <div class="dashboard-header">
        <h1 class="dashboard-title">OpenMRS Dependency Vulnerability Report</h1>
        <span class="title-accent"></span>
        <p class="dashboard-subtitle">A summary of known security vulnerabilities detected across OpenMRS modules by automated dependency scanning. Each module lists its vulnerable dependencies, severity levels, and recommended fix versions to help maintainers prioritize upgrades.</p>
      </div>
      <div class="severity-filter" aria-label="Filter vulnerabilities by severity">
        <span class="severity-filter-label">Filter by severity</span>
        <div class="severity-filter-options" role="group">
          ${SEVERITIES.map(
            (severity) => `
              <button
                type="button"
                class="severity-filter-button${selectedSeverity === severity ? " is-selected" : ""}"
                data-severity="${severity}"
                aria-pressed="${selectedSeverity === severity}"
              >${severity === "All" ? "All severities" : severity}</button>
            `,
          ).join("")}
        </div>
      </div>
      <cds-accordion alignment="start" class="project-accordion">
        ${accordionItems || '<p class="no-data filter-empty-state">No vulnerabilities found for this severity.</p>'}
      </cds-accordion>
    `;
}

function filterProjects(projects, selectedSeverity) {
  if (selectedSeverity === "All") return projects;

  const normalizedSeverity = selectedSeverity.toLowerCase();

  return projects
    .map((project) => {
      const dependencies = project.dependencies
        .map((dependency) => {
          const cves = dependency.cves.filter(
            (cve) => cve.severity.toLowerCase() === normalizedSeverity,
          );
          if (cves.length === 0) return null;

          return {
            ...dependency,
            severity: selectedSeverity,
            cveCount: cves.length,
            cves,
          };
        })
        .filter(Boolean);

      if (dependencies.length === 0) return null;

      return {
        ...project,
        highestSeverity: getHighestSeverity(dependencies),
        dependencies,
      };
    })
    .filter(Boolean);
}

function getHighestSeverity(dependencies) {
  return dependencies.reduce((highest, dependency) => {
    const currentOrder = SEVERITY_ORDER[dependency.severity.toLowerCase()];
    const highestOrder = SEVERITY_ORDER[highest.toLowerCase()];
    return currentOrder < highestOrder ? dependency.severity : highest;
  }, "-");
}

// Run on DOM ready
document.addEventListener("DOMContentLoaded", init);
