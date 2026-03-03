function DependencyRow ({ dependency}) {
    const [open, setOpen] = React.useState(false);
    const severity = getHighestSeverityRank(dependency.cves);
    const highestScore = getHighestSeverityScore(dependency.cves);

    return (
        <div className='border-t py-4'>
            <div className='flex justify-between items-center cursor-pointer'
                onClick={() => setOpen(!open)}>
                <div>
                    <div className='font-semibold text-lg'> {dependency.name}</div>
                    <div className='text-sm text-gray-500'>Version: {dependency.version}</div>
                </div>
                <div className='flex items-center gap-4'>
                    <SeverityTag severity={severity} />
                    <div>Score: {highestScore}</div>
                </div>
            </div>

            {open && <CVETable cves = {dependency.cves} />}
        </div>
    );
}