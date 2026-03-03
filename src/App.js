function App() {
  const [repos, setRepos] = React.useState([]);

  React.useEffect(() => {
    Promise.all([
      fetch("data/openmrs-core.json").then((r) => r.json()),
      fetch("data/openmrs-module-billing.json").then((r) => r.json()),
      fetch("data/openmrs-module-idgen.json").then((r) => r.json()),
    ]).then(([core, billing, idgen]) => {
      setRepos([
        normalizeVulnerabilityReport(core, "openmrs-core"),
        normalizeVulnerabilityReport(billing, "openmrs-module-billing"),
        normalizeVulnerabilityReport(idgen, "openmrs-module-idgen"),
      ]);
    });
  }, []);

  return (
    <div className="max-w-6xl mx-auto py-10 px-6">
      <h1 className="text-4xl font-bold mb-8">
        OpenMRS Dependency Vulnerability Report
      </h1>

      {repos.map((repo, index) => (
        <RepoSection key={index} repo={repo} />
      ))}
    </div>
  );
}

ReactDOM.createRoot(document.getElementById("root")).render(<App />);