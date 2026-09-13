import { SEVERITY_FILTERS } from "../helpers.js";

const FILTER_NAME = "severity-filter";
const HIDDEN_CLASS = "filtered-out";

/**
 * Render the sticky severity filter bar.
 *
 * Uses native radio inputs so that only one severity can ever be active and
 * keyboard support (Tab into the group, arrow keys between options, Space to
 * select) comes from the platform rather than from custom key handling.
 */
export function renderFilterBar() {
  const options = SEVERITY_FILTERS.map(({ value, label }, index) => {
    const id = `severity-filter-${value}`;
    return `
      <input
        type="radio"
        class="severity-filter__input"
        name="${FILTER_NAME}"
        id="${id}"
        value="${value}"
        data-label="${label}"
        ${index === 0 ? "checked" : ""}
      />
      <label class="severity-filter__chip" for="${id}" data-severity="${value}">${label}</label>
    `;
  }).join("");

  return `
    <div class="filter-bar">
      <fieldset class="severity-filter">
        <legend class="severity-filter__legend">Filter vulnerabilities by severity</legend>
        <span class="severity-filter__title" aria-hidden="true">Severity</span>
        <div class="severity-filter__options">${options}</div>
      </fieldset>
      <p class="filter-status" role="status" aria-live="polite"></p>
    </div>
  `;
}

/**
 * Wire the filter bar up to the rendered modules and apply the initial filter.
 *
 * @param {ParentNode} root container holding both the filter bar and the modules
 */
export function initSeverityFilter(root) {
  const inputs = root.querySelectorAll(`input[name="${FILTER_NAME}"]`);
  if (inputs.length === 0) return;

  inputs.forEach((input) => {
    input.addEventListener("change", () => {
      if (input.checked) applySeverityFilter(root, input.value, input.dataset.label);
    });
  });

  const active = Array.from(inputs).find((input) => input.checked) || inputs[0];
  active.checked = true;
  applySeverityFilter(root, active.value, active.dataset.label);
}

/**
 * Show only the vulnerabilities matching `severity` across every module.
 * "all" restores the full data set.
 *
 * @param {ParentNode} root container holding the rendered modules
 * @param {string} severity "all" | "critical" | "high" | "medium" | "low"
 * @param {string} [label] human readable name used in the status/fallback copy
 */
export function applySeverityFilter(root, severity, label = severity) {
  const showAll = severity === "all";
  const modules = root.querySelectorAll(".project-accordion-item");

  let matchedCves = 0;
  let matchedModules = 0;

  modules.forEach((module) => {
    const depRows = module.querySelectorAll(".dep-row");
    let visibleDeps = 0;

    depRows.forEach((depRow) => {
      const expandedRow = depRow.nextElementSibling;
      const cveRows = expandedRow
        ? expandedRow.querySelectorAll(".cve-row")
        : [];

      let visibleCves = 0;
      cveRows.forEach((cveRow) => {
        const matches = showAll || cveRow.dataset.severity === severity;
        toggleHidden(cveRow, !matches);
        if (matches) visibleCves += 1;
      });

      // Dependencies always carry at least one CVE row, but fall back to the
      // row's own (highest) severity if a report ever omits the details.
      const depMatches =
        cveRows.length > 0
          ? visibleCves > 0
          : showAll || depRow.dataset.severity === severity;

      toggleHidden(depRow, !depMatches);
      if (expandedRow) toggleHidden(expandedRow, !depMatches);

      updateCveCount(depRow, showAll ? null : visibleCves);

      if (depMatches) {
        visibleDeps += 1;
        matchedCves += cveRows.length > 0 ? visibleCves : 1;
      }
    });

    const table = module.querySelector(".dep-table");
    const fallback = module.querySelector(".module-no-results");
    const hasMatches = visibleDeps > 0;

    if (depRows.length > 0) {
      if (table) toggleHidden(table, !hasMatches);
      if (fallback) {
        fallback.textContent = `No ${label.toLowerCase()} vulnerabilities in this module.`;
        toggleHidden(fallback, hasMatches);
      }
    }

    module.classList.toggle("module-empty", !hasMatches);
    if (hasMatches) matchedModules += 1;
  });

  updateStatus(root, {
    showAll,
    label,
    matchedCves,
    matchedModules,
    totalModules: modules.length,
  });
}

function toggleHidden(element, hide) {
  element.classList.toggle(HIDDEN_CLASS, hide);
}

/**
 * Keep the "CVEs" column honest: while a filter is active it counts only the
 * CVE rows that are actually on screen.
 */
function updateCveCount(depRow, visibleCves) {
  const cell = depRow.querySelector(".dep-cve-count");
  if (!cell) return;
  const total = cell.dataset.total ?? cell.textContent.trim();
  cell.dataset.total = total;
  cell.textContent = visibleCves === null ? total : String(visibleCves);
}

function updateStatus(root, { showAll, label, matchedCves, matchedModules, totalModules }) {
  const status = root.querySelector(".filter-status");
  if (!status) return;

  if (showAll) {
    status.textContent = `Showing all vulnerabilities across ${totalModules} ${plural(totalModules, "module")}.`;
    return;
  }

  status.textContent = matchedCves === 0
    ? `No ${label.toLowerCase()} vulnerabilities found.`
    : `Showing ${matchedCves} ${label.toLowerCase()} ${plural(matchedCves, "vulnerability", "vulnerabilities")} in ${matchedModules} of ${totalModules} ${plural(totalModules, "module")}.`;
}

function plural(count, singular, pluralForm = `${singular}s`) {
  return count === 1 ? singular : pluralForm;
}
