import { Container } from "../components/container"
import { ModuleCard } from "../components/dropdowncards/firstlayer/modulecard"
import { useEffect, useState } from "react"
import { loadModuleReports } from "../lib/vulnerability-data"
import type { ModuleReport, SeverityLevel } from "../types/vulnerability"

const severityPriority: Record<SeverityLevel, number> = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
}

export const Landing = () => {
    const [modules, setModules] = useState<ModuleReport[]>([])
    const [loading, setLoading] = useState(true)

    useEffect(() => {
        const loadReports = async () => {
            const moduleReports = await loadModuleReports()
            const sortedModules = [...moduleReports].sort((first, second) => {
                const severityDiff = severityPriority[second.severity] - severityPriority[first.severity]
                if (severityDiff !== 0) return severityDiff
                return first.moduleName.localeCompare(second.moduleName)
            })

            setModules(sortedModules)
            setLoading(false)
        }

        loadReports().catch(() => {
            setModules([])
            setLoading(false)
        })
    }, [])

    return <div className="flex justify-center">
        <Container className="">

            <div>
                <h1 className="text-5xl font-normal py-6">
                    OpenMRS Dependency Vulnerability Report
                </h1>

                <h2 className="text-md"> A summary of known security vulnerabilities detected across OpenMRS modules by automated dependency scanning. Each module lists its vulnerable dependencies, severity levels, and recommended fix versions to help maintainers prioritize upgrades. </h2>
            </div>

            <div className="flex flex-col gap-4 pt-10">
                {loading && <div className="text-sm text-neutral-500">Loading vulnerability reports...</div>}
                {!loading && modules.map((module) => (
                    <ModuleCard key={module.moduleName} module={module} />
                ))}
            </div>

        </Container>
    </div>
}