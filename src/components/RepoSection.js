function RepoSection ({ repo }) {
    const [open, setOpen] = React.useState(true);
    const [sortBy, setSortBy] = React.useState("severity");
    const allCves = repo.dependencies.flatMap((d) => d.cves);
    const repoSeverity = getHighestSeverityRank(allCves);
    const sortedDeps = [...repo.dependencies].sort((a, b) => {
      if (sortBy === "severity") {
        return (
          severityRank[getHighestSeverityRank(b.cves)] -
          severityRank[getHighestSeverityRank(a.cves)]
        );
      }

      if (sortBy === "score") {
        const bScore = getHighestSeverityScore(b.cves);
        const aScore = getHighestSeverityScore(a.cves);
        if (typeof bScore === "number" && typeof aScore === "number") {
          return bScore - aScore;
        }
        return 0;
      }

      return a.name.localeCompare(b.name);
    });
    return (
      <div className="bg-white shadow-md rounded-md mb-8">
        <div
          className="p-6 flex justify-between items-center cursor-pointer border-b"
          onClick={() => setOpen(!open)}
        >
          <h2 className="text-2xl font-bold">{repo.name}</h2>
          <SeverityTag severity={repoSeverity} />
        </div>

        {open && (
          <div className="p-6">
            <div className="mb-6">
              <label className="bx--label">Sort Dependencies</label>
              <div className="bx--select">
                <select
                  className="bx--select-input"
                  value={sortBy}
                  onChange={(e) => setSortBy(e.target.value)}
                >
                  <option value="severity">Severity</option>
                  <option value="score">Highest CVE Score</option>
                  <option value="name">Name (A–Z)</option>
                </select>
              </div>
            </div>

            {sortedDeps.map((dep, index) => (
              <DependencyRow key={dep.name + index} dependency={dep} />
            ))}
          </div>
        )}
      </div>
    );
}