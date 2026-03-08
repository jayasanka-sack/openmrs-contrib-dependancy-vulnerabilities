const REPORT_PATHS = [
    { path: "../data/openmrs-core.json", name: "OpenMRS Core" },
    { path: "../data/openmrs-module-billing.json", name: "OpenMRS Billing Module" },
    { path: "../data/openmrs-module-idgen.json", name: "OpenMRS ID Gen Module" },
];

function getScore(vulnerability) {
    const scoreCandidates = [
        vulnerability?.cvss,
        vulnerability?.cvssScore,
        vulnerability?.score,
        vulnerability?.details?.cvss,
        vulnerability?.details?.score,
        vulnerability?.cvss_v3?.baseScore,
        vulnerability?.cvss_v2?.score,
    ];

    const score = scoreCandidates.find(
        (value) => value !== undefined && value !== null && value !== ""
    );

    return score ?? "-";
}

function toCell(value) {
    return value === undefined || value === null || value === "" ? "-" : value;
}

function getNumericScore(vulnerability) {
    const scoreValue = Number(getScore(vulnerability));
    return Number.isFinite(scoreValue) ? scoreValue : null;
}

function getSeverityRank(severity) {
    const severityMap = {
        critical: 4,
        high: 3,
        medium: 2,
        low: 1,
        unknown: 0,
    };

    const normalizedSeverity = String(severity || "").toLowerCase();
    return severityMap[normalizedSeverity] ?? 0;
}

function severityRank(severity) {
    const severityMap = {
        critical: 4,
        high: 3,
        medium: 2,
        low: 1,
    };

    const normalizedSeverity = String(severity || "").toLowerCase();
    return severityMap[normalizedSeverity] ?? 0;
}

function getHighestSeverity(vulnerabilities) {
    let highest = null;
    let highestRank = 0;

    vulnerabilities.forEach((vulnerability) => {
        const severity = vulnerability?.severity;
        const rank = getSeverityRank(severity);

        if (rank > highestRank) {
            highestRank = rank;
            highest = severity;
        }
    });

    return highest || "-";
}

function getHighestScore(vulnerabilities) {
    let highest = null;

    vulnerabilities.forEach((vulnerability) => {
        const score = getNumericScore(vulnerability);

        if (score !== null && (highest === null || score > highest)) {
            highest = score;
        }
    });

    return highest;
}

function countVulnerabilitiesBySeverity(vulnerabilities) {
    const counts = {
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
    };

    vulnerabilities.forEach((vulnerability) => {
        const severity = String(vulnerability?.severity || "").toLowerCase();
        if (counts.hasOwnProperty(severity)) {
            counts[severity]++;
        }
    });

    return counts;
}

function getFixVersion(vulnerability) {
    const candidates = [
        vulnerability?.fix,
        vulnerability?.fixedVersion,
        vulnerability?.fix_version,
        vulnerability?.fixVersion,
        vulnerability?.fixed_in,
        vulnerability?.details?.fix,
        vulnerability?.details?.fixedVersion,
    ];

    const fixVersion = candidates.find(
        (value) => value !== undefined && value !== null && value !== ""
    );

    return fixVersion ?? "-";
}

function renderRows(vulnerabilities, tableBody) {
    if (!tableBody) {
        return;
    }

    vulnerabilities.forEach((vulnerability) => {
        const cveId = vulnerability?.id || vulnerability?.name;
        const severity = vulnerability?.severity;
        const score = toCell(getScore(vulnerability));
        const fixVersion = toCell(getFixVersion(vulnerability));
        const severityText = toCell(severity);
        const severityClass = String(severity || "").toLowerCase();

        const row = document.createElement("tr");

        const cveCell = document.createElement("td");
        if (cveId && cveId !== "-") {
            const link = document.createElement("a");
            link.href = `https://nvd.nist.gov/vuln/detail/${cveId}`;
            link.textContent = cveId;
            link.target = "_blank";
            link.rel = "noopener noreferrer";
            cveCell.appendChild(link);
        } else {
            cveCell.textContent = toCell(cveId);
        }

        const severityCell = document.createElement("td");
        severityCell.textContent = severityText;
        if (severityClass) {
            severityCell.classList.add(severityClass);
        }

        const scoreCell = document.createElement("td");
        scoreCell.textContent = score;

        const fixCell = document.createElement("td");
        fixCell.textContent = fixVersion;

        row.appendChild(cveCell);
        row.appendChild(severityCell);
        row.appendChild(scoreCell);
        row.appendChild(fixCell);

        tableBody.appendChild(row);
    });
}

function groupVulnerabilitiesByDependency(vulnerabilities) {
    const grouped = new Map();

    vulnerabilities.forEach((vulnerability) => {
        const dependencyName =
            vulnerability?.location?.dependency?.package?.name || "-";

        if (!grouped.has(dependencyName)) {
            grouped.set(dependencyName, []);
        }

        grouped.get(dependencyName).push(vulnerability);
    });

    return grouped;
}

function getHighestSeverityForDependency(vulns) {
    let highest = null;
    let highestRank = 0;

    vulns.forEach((vulnerability) => {
        const severity = vulnerability?.severity;
        const rank = getSeverityRank(severity);

        if (rank > highestRank) {
            highestRank = rank;
            highest = severity;
        }
    });

    return highest || "-";
}

function sortDependenciesByVulnerability(dependencyMap) {
    return Array.from(dependencyMap.entries())
        .sort((a, b) => {
            const [nameA, vulnsA] = a;
            const [nameB, vulnsB] = b;

            const severityA = getHighestSeverityForDependency(vulnsA);
            const severityB = getHighestSeverityForDependency(vulnsB);
            const rankA = getSeverityRank(severityA);
            const rankB = getSeverityRank(severityB);

            if (rankA !== rankB) {
                return rankB - rankA;
            }

            const scoreA = getHighestScore(vulnsA) || 0;
            const scoreB = getHighestScore(vulnsB) || 0;

            if (scoreA !== scoreB) {
                return scoreB - scoreA;
            }

            return nameA.localeCompare(nameB);
        })
        .map(([name, vulns]) => ({ name, vulnerabilities: vulns }));
}

function renderDependencyItem(dependency) {
    const item = document.createElement("div");
    item.className = "dependency-item expanded";
    item.dataset.dependency = dependency.name;

    const header = document.createElement("div");
    header.className = "dependency-header";

    const toggle = document.createElement("span");
    toggle.className = "dependency-toggle";
    toggle.textContent = "▼";

    const name = document.createElement("span");
    name.className = "dependency-name";
    name.textContent = dependency.name;

    const highestSeverity = getHighestSeverityForDependency(dependency.vulnerabilities);
    const severityClass = String(highestSeverity || "").toLowerCase();

    const badge = document.createElement("span");
    badge.className = `severity-badge ${severityClass}`;
    badge.textContent = toCell(highestSeverity);

    const count = document.createElement("span");
    count.className = "cve-count";
    count.textContent = `${dependency.vulnerabilities.length} CVE${dependency.vulnerabilities.length !== 1 ? "s" : ""}`;

    header.appendChild(toggle);
    header.appendChild(name);
    header.appendChild(badge);
    header.appendChild(count);

    const tableContainer = document.createElement("div");
    tableContainer.className = "cve-table-container";

    const table = document.createElement("table");
    table.className = "cve-table";

    const thead = document.createElement("thead");
    const headerRow = document.createElement("tr");
    ["CVE ID", "Severity", "Score", "Fix Version"].forEach((colName) => {
        const th = document.createElement("th");
        th.textContent = colName;
        headerRow.appendChild(th);
    });
    thead.appendChild(headerRow);

    const tbody = document.createElement("tbody");
    table.appendChild(thead);
    table.appendChild(tbody);

    const sorted = dependency.vulnerabilities.slice().sort((a, b) => {
        const scoreA = getNumericScore(a) ?? 0;
        const scoreB = getNumericScore(b) ?? 0;
        return scoreB - scoreA;
    });

    renderRows(sorted, tbody);

    tableContainer.appendChild(table);

    item.appendChild(header);
    item.appendChild(tableContainer);

    header.addEventListener("click", () => {
        const isExpanded = item.classList.contains("expanded");
        if (isExpanded) {
            item.classList.remove("expanded");
            item.classList.add("collapsed");
        } else {
            item.classList.remove("collapsed");
            item.classList.add("expanded");
        }
    });

    return item;
}



async function loadVulnerabilityReports() {
    const summaryNode = document.getElementById("dependency-data");

    try {
        const repositories = [];

        for (const { path, name } of REPORT_PATHS) {
            try {
                const response = await fetch(path);

                if (!response.ok) {
                    console.warn(`Failed to fetch ${name} (${response.status})`);
                    continue;
                }

                const report = await response.json();
                const vulnerabilities = Array.isArray(report?.vulnerabilities)
                    ? report.vulnerabilities
                    : [];

                repositories.push({
                    repoName: name,
                    vulnerabilities: vulnerabilities,
                });
            } catch (error) {
                console.warn(`Failed to load ${name}:`, error);
            }
        }

        if (repositories.length === 0) {
            throw new Error("No vulnerability reports could be loaded.");
        }

        const totalVulnerabilities = repositories.reduce(
            (sum, repo) => sum + repo.vulnerabilities.length,
            0
        );

        summaryNode.textContent = `Loaded ${totalVulnerabilities} vulnerabilities from ${repositories.length} repositories.`;
        renderDashboard(repositories);
    } catch (error) {
        summaryNode.textContent = "Unable to load vulnerability reports.";
        console.error(error);
    }
}

function sortRepositories(repositories) {
    return repositories.slice().sort((a, b) => {
        const severityA = getHighestSeverity(a.vulnerabilities);
        const severityB = getHighestSeverity(b.vulnerabilities);
        const rankA = getSeverityRank(severityA);
        const rankB = getSeverityRank(severityB);

        if (rankA !== rankB) {
            return rankB - rankA;
        }

        const scoreA = getHighestScore(a.vulnerabilities) || 0;
        const scoreB = getHighestScore(b.vulnerabilities) || 0;

        if (scoreA !== scoreB) {
            return scoreB - scoreA;
        }

        return a.repoName.localeCompare(b.repoName);
    });
}

function renderRepositorySection(repository) {
    const section = document.createElement("section");
    section.className = "repository-section expanded";
    section.dataset.repository = repository.repoName;

    const highestSeverity = getHighestSeverity(repository.vulnerabilities);
    const severityClass = String(highestSeverity || "").toLowerCase();

    const header = document.createElement("div");
    header.className = "repository-header";
    header.style.cursor = "pointer";

    const toggle = document.createElement("span");
    toggle.className = "repository-toggle";
    toggle.textContent = "▼";

    const title = document.createElement("h2");
    title.textContent = repository.repoName;
    title.className = "repository-title";

    const badge = document.createElement("span");
    badge.className = `severity-badge ${severityClass}`;
    badge.textContent = toCell(highestSeverity);

    const counts = countVulnerabilitiesBySeverity(repository.vulnerabilities);
    const summary = document.createElement("div");
    summary.className = "vulnerability-summary";
    summary.textContent = `Critical: ${counts.critical} | High: ${counts.high} | Medium: ${counts.medium} | Low: ${counts.low}`;

    header.appendChild(toggle);
    header.appendChild(title);
    header.appendChild(badge);
    header.appendChild(summary);

    const dependenciesList = document.createElement("div");
    dependenciesList.className = "dependencies-list";

    const grouped = groupVulnerabilitiesByDependency(repository.vulnerabilities);
    const sorted = sortDependenciesByVulnerability(grouped);

    sorted.forEach((dependency) => {
        const item = renderDependencyItem(dependency);
        dependenciesList.appendChild(item);
    });

    section.appendChild(header);
    section.appendChild(dependenciesList);

    header.addEventListener("click", () => {
        const isExpanded = section.classList.contains("expanded");
        if (isExpanded) {
            section.classList.remove("expanded");
            section.classList.add("collapsed");
        } else {
            section.classList.remove("collapsed");
            section.classList.add("expanded");
        }
    });

    return section;
}

function renderDashboard(repositories) {
    const container = document.querySelector("#repositories-container");
    if (!container) {
        return;
    }

    container.innerHTML = "";

    const sorted = sortRepositories(repositories);
    sorted.forEach((repository) => {
        const section = renderRepositorySection(repository);
        container.appendChild(section);
    });
}

loadVulnerabilityReports();

