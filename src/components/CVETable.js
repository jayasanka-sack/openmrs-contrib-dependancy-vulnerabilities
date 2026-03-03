function CVETable ({ cves }) {
    if (!cves || !Array.isArray(cves)) return null;

    const sorted = [...cves].sort((a,b) => {
        if(typeof b.score === 'number' && typeof a.score === 'number') {
            return b.score - a.score;
        }
        return 0;
    });

    return (
        <table className='bx--data-table w-full mt-4'>
            <thead>
                <tr>
                    <th>CVE ID</th>
                    <th>Severity</th>
                    <th>Score</th>
                    <th>CWE</th>
                    <th>Affected versions</th>
                    <th>Fixed in</th>
                </tr>
            </thead>
            <tbody>
                {sorted.map(cve => (
                    <tr key={cve.id}>
                        <td>{cve.id}</td>
                        <td><SeverityTag severity={cve.severity} /></td>
                        <td>{cve.score}</td>
                        <td>{cve.cwe}</td>
                        <td>{cve.affectedVersions}</td>
                        <td>{cve.fixedIn}</td>
                    </tr>
                ))}
            </tbody>
        </table>
    );

}