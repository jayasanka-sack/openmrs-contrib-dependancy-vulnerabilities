const JSON_FILES = [
    'data/openmrs-core.json',
    'data/openmrs-module-billing.json',
    'data/openmrs-module-idgen.json'
];

const SEVERITY_WEIGHT = {
    'Critical': 4,
    'High': 3,
    'Medium': 2,
    'Low': 1,
    'Unknown': 0
};

document.addEventListener('DOMContentLoaded', () => {
    loadData();
});

async function loadData() {
    const reposData = [];
    
    // Determine Phase 1 or 2 (currently handles local files)
    // For Phase 2, we would fetch from GitHub API here.
    
    for (const fileUrl of JSON_FILES) {
        try {
            const repoName = fileUrl.split('/').pop().replace('.json', '');
            const response = await fetch(fileUrl);
            if (!response.ok) throw new Error(`HTTP error! status: ${response.status}`);
            const data = await response.json();
            reposData.push(processRepoData(repoName, data));
        } catch (error) {
            console.error(`Error loading ${fileUrl}:`, error);
        }
    }
    
    // Sort repos: highest severity first, then by max score, then by name
    reposData.sort((a, b) => {
        if (a.severityWeight !== b.severityWeight) {
            return b.severityWeight - a.severityWeight;
        }
        if (a.highestScore !== b.highestScore) {
            return b.highestScore - a.highestScore;
        }
        return a.repoName.localeCompare(b.repoName);
    });

    renderDashboard(reposData);
}

function processRepoData(repoName, data) {
    const dependenciesMap = new Map();
    let highestRepoSeverityWeight = 0;
    let highestRepoScore = 0;
    
    (data.vulnerabilities || []).forEach(vuln => {
        const depName = vuln.location?.dependency?.package?.name || 'Unknown Dependency';
        const depVersion = vuln.location?.dependency?.version || '-';
        
        if (!dependenciesMap.has(depName)) {
            dependenciesMap.set(depName, {
                name: depName,
                version: depVersion,
                cves: [],
                highestSeverityWeight: 0,
                highestSeverity: 'Unknown',
                highestScore: 0,
                hasExploit: false,
                fixVersion: '-'
            });
        }
        
        const dep = dependenciesMap.get(depName);
        const severity = vuln.severity || 'Unknown';
        const severityWeight = SEVERITY_WEIGHT[severity] || 0;
        
        // Check exploit
        const hasExploit = (vuln.links || []).some(link => link.name && link.name.toUpperCase().includes('EXPLOIT'));
        if (hasExploit) dep.hasExploit = true;
        
        // Process Score
        let scoreVal = '-';
        let numScore = 0;
        if (vuln.cvss_v3 && vuln.cvss_v3.base_score !== undefined) {
             scoreVal = vuln.cvss_v3.base_score + '/10';
             numScore = vuln.cvss_v3.base_score;
        } else if (vuln.cvss_v2 && vuln.cvss_v2.base_score !== undefined) {
             scoreVal = vuln.cvss_v2.base_score + '/10';
             numScore = vuln.cvss_v2.base_score;
        }
        
        // Store highest severity for repo
        if (severityWeight > highestRepoSeverityWeight) {
            highestRepoSeverityWeight = severityWeight;
        }
        if (numScore > highestRepoScore) {
            highestRepoScore = numScore;
        }
        
        // Store highest severity for dependency
        if (severityWeight > dep.highestSeverityWeight) {
            dep.highestSeverityWeight = severityWeight;
            dep.highestSeverity = severity;
        }
        if (numScore > dep.highestScore) {
            dep.highestScore = numScore;
        }
        
        // Fixed In
        let fixedIn = '-';
        if (vuln.solution) {
            // Attempt to extract version from solution string if possible, or just use string
            // Given phase 1 requirements, if missing, show '-'
            // Could also look at fixed_version if present in other schema versions
            fixedIn = vuln.fixed_version || '-'; 
        }
        // In this schema, it might be in `vuln.remediations[0].fixes[0].id` or similar, check schema... 
        // We'll rely on the JSON data provided.
        // Also checking for 'fixedIn' explicitly if they added it
        if(vuln.fixedIn) fixedIn = vuln.fixedIn;

        const cveId = vuln.id || '-';
        
        dep.cves.push({
            id: cveId,
            severity: severity,
            severityWeight: severityWeight,
            score: scoreVal,
            numScore: numScore,
            description: vuln.description ? truncateText(vuln.description, 150) : '-',
            affectedVersions: depVersion !== '-' ? `\u2265 ${depVersion}` : '-',
            fixedIn: fixedIn,
            cwe: getCWE(vuln.identifiers) || '-'
        });
    });
    
    const dependencies = Array.from(dependenciesMap.values());
    
    // Sort dependencies: severity, then score, then name
    dependencies.sort((a, b) => {
        if (a.highestSeverityWeight !== b.highestSeverityWeight) {
            return b.highestSeverityWeight - a.highestSeverityWeight;
        }
        if (a.highestScore !== b.highestScore) {
            return b.highestScore - a.highestScore;
        }
        return a.name.localeCompare(b.name);
    });
    
    // Sort CVEs within dependencies
    dependencies.forEach(dep => {
        // Collect all valid fixed iterations to find the highest for the module
        // We'll just take the max if provided, but for simplicity if not we stick to `-`
        
        dep.cves.sort((a, b) => {
            if (a.numScore !== b.numScore) {
                return b.numScore - a.numScore;
            }
            if (a.severityWeight !== b.severityWeight) {
                 return b.severityWeight - a.severityWeight;
            }
            return a.id.localeCompare(b.id);
        });
    });

    return {
        repoName: repoName,
        dependencies: dependencies,
        highestSeverity: Object.keys(SEVERITY_WEIGHT).find(k => SEVERITY_WEIGHT[k] === highestRepoSeverityWeight) || 'Unknown',
        severityWeight: highestRepoSeverityWeight,
        highestScore: highestRepoScore
    };
}

function getCWE(identifiers) {
    if (!identifiers) return '-';
    const cweId = identifiers.find(id => id.type === 'CWE');
    return cweId ? cweId.name : '-';
}

function truncateText(text, length) {
    if (text.length <= length) return text;
    return text.substring(0, length) + '...';
}

function getSeverityClass(severity) {
    return severity.toLowerCase();
}

function renderDashboard(reposData) {
    const container = document.getElementById('repositories-container');
    const loading = document.getElementById('loading');
    
    if (loading) loading.style.display = 'none';
    
    reposData.forEach(repo => {
        const repoCard = document.createElement('div');
        repoCard.className = 'repo-card';
        
        repoCard.innerHTML = `
            <div class="repo-header" onclick="toggleElement(this.nextElementSibling, this.querySelector('.chevron'))">
                <div class="repo-title-wrapper">
                    <h2 class="repo-title">${repo.repoName}</h2>
                    <span class="severity-pill ${getSeverityClass(repo.highestSeverity)}">${repo.highestSeverity}</span>
                </div>
                <div class="chevron">
                    <svg viewBox="0 0 24 24"><polyline points="6 9 12 15 18 9"></polyline></svg>
                </div>
            </div>
            <div class="repo-content">
                <table class="dependency-table">
                    <thead>
                        <tr>
                            <th>Dependency</th>
                            <th>Version</th>
                            <th>Severity <span class="sort-icon"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor"><path stroke-linecap="round" stroke-linejoin="round" d="M8 7l4-4m0 0l4 4m-4-4v18"></path></svg></span></th>
                            <th>CVEs</th>
                            <th>Exploit?</th>
                            <th>Fix Version</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${repo.dependencies.map(dep => `
                            <tr class="dependency-row" onclick="toggleDependencyRow(this)">
                                <td>
                                    <div class="dependency-name-cell">
                                        <div class="dependency-chevron">
                                            <svg viewBox="0 0 24 24"><polyline points="9 18 15 12 9 6"></polyline></svg>
                                        </div>
                                        ${dep.name}
                                    </div>
                                </td>
                                <td>${dep.version}</td>
                                <td><span class="severity-pill ${getSeverityClass(dep.highestSeverity)}">${dep.highestSeverity}</span></td>
                                <td>${dep.cves.length}</td>
                                <td>${dep.hasExploit ? 'Yes' : '-'}</td>
                                <td>${dep.fixVersion}</td>
                            </tr>
                            <tr class="cve-row">
                                <td colspan="6" class="cve-row-inner-td">
                                    <div class="cve-content-wrapper">
                                        <table class="cve-table">
                                            <thead>
                                                <tr>
                                                    <th>CVE ID</th>
                                                    <th>Severity</th>
                                                    <th>Score</th>
                                                    <th>Description</th>
                                                    <th>Affected Versions</th>
                                                    <th>Fixed In</th>
                                                    <th>CWE</th>
                                                </tr>
                                            </thead>
                                            <tbody>
                                                ${dep.cves.map(cve => `
                                                    <tr>
                                                        <td><a href="https://nvd.nist.gov/vuln/detail/${cve.id}" target="_blank" class="cve-link">${cve.id}</a></td>
                                                        <td><span class="severity-pill ${getSeverityClass(cve.severity)}">${cve.severity}</span></td>
                                                        <td>${cve.score}</td>
                                                        <td class="cve-description">${cve.description}</td>
                                                        <td>${cve.affectedVersions}</td>
                                                        <td>${cve.fixedIn}</td>
                                                        <td>${cve.cwe}</td>
                                                    </tr>
                                                `).join('')}
                                            </tbody>
                                        </table>
                                    </div>
                                </td>
                            </tr>
                        `).join('')}
                    </tbody>
                </table>
            </div>
        `;
        
        container.appendChild(repoCard);
    });
}

function toggleElement(contentEl, chevronEl) {
    if (contentEl.classList.contains('open')) {
        contentEl.classList.remove('open');
        chevronEl.classList.remove('open');
    } else {
        contentEl.classList.add('open');
        chevronEl.classList.add('open');
    }
}

function toggleDependencyRow(rowEl) {
    const nextRow = rowEl.nextElementSibling;
    const chevronEl = rowEl.querySelector('.dependency-chevron');
    
    if (nextRow && nextRow.classList.contains('cve-row')) {
        if (nextRow.classList.contains('open')) {
            nextRow.classList.remove('open');
            chevronEl.classList.remove('open');
        } else {
            nextRow.classList.add('open');
            chevronEl.classList.add('open');
        }
    }
}

// Global functions for inline handlers
window.toggleElement = toggleElement;
window.toggleDependencyRow = toggleDependencyRow;
