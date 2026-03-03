
/**
 * Not sure about exact calculation of severity rank, so let's assume
 * the values from 1 to 4. Will modify after having a clear idea about calculation later
 */

const severityRank = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
};

function normalizeVulnerabilityReport(json, repoName) {
    const map = {};
    (json.vulnerabilities || []).forEach((vulnerability) => { 
        const package = vulnerability?.location?.dependency?.package?.name || 'unknown-package';
        const version = vulnerability?.dependency?.version || '-';
        const key = `${pacakge}@${version}`;

        if(!map[key]) {
            map[key] = {
                name: package,
                version,
                cves: []
            };
        }

        map[key].cves.push({
            id: vulnerability.id || '-',
            severity: vulnerability.severity || '-',
            description: vulnerability.description || '-',
            score: vulnerability?.cvssScore ?? '-',
            cwe: vulnerability?.cwe ?? '-',
            affectedVersions: vulnerability?.affectedVersions ?? '-',
            fixedIn: vulnerability?.fixedInVersion ?? '-'
        });
    });

    return {
        name: repoName,
        dependencies: Object.values(map)
    };

    function getHighestSeverityRank(cves) {
        return cves.reduce((max, cve) => severityRank[cve.severity] > severityRank[max] ? cve.severity : max, "Low");
    }

    function getHighestSeverityScore(cves) {
        const scores = cves.map(c => c.score).filter(s => typeof s === 'number');

        return scores.length ? Math.max(...scores) : '-';
    }
}