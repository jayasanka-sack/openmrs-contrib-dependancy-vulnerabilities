
/**
 * Not sure about exact calculation of severity rank, so let's assume
 * the values from 1 to 4. Will modify after having a clear idea about calculation later
 */

const severityRank = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
};

function normalizeVulnerabilityReport(json, repoName) {
  const map = {};

  (json.vulnerabilities || []).forEach((vuln) => {
    const pkg = vuln?.location?.dependency?.package?.name || "Unknown Package";

    const version = vuln?.location?.dependency?.version || "-";

    const key = `${pkg}@${version}`;

    if (!map[key]) {
      map[key] = {
        name: pkg,
        version,
        cves: [],
      };
    }

    map[key].cves.push({
      id: vuln.id || "-",
      severity: (vuln.severity || "").toUpperCase(),
      description: vuln.description || "-",
      score: "-", // NOT available in this format
      cwe: "-", // NOT available
      affectedVersions: "-", // NOT available
      fixedIn: "-", // NOT available
    });
  });
  console.log(json.dependencies);

  return {
    name: repoName,
    dependencies: Object.values(map),
  };
}
function getHighestSeverityRank(cves) {
  return cves.reduce(
    (max, cve) =>
      severityRank[cve.severity] > severityRank[max] ? cve.severity : max,
    "Low",
  );
}

function getHighestSeverityScore(cves) {
  const scores = cves.map((c) => c.score).filter((s) => typeof s === "number");

  return scores.length ? Math.max(...scores) : "-";
}
