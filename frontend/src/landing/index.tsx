import { Container } from "../components/container"
import { RepositoryCard } from "../components/dropdowncards/firstlayer/repositorycard"
import { useEffect, useState } from "react"
import { loadRepositoryReports } from "../lib/vulnerability-data"
import type { RepositoryReport, SeverityLevel } from "../types/vulnerability"

const severityPriority: Record<SeverityLevel, number> = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
}

export const Landing = () => {
    const [repositories, setRepositories] = useState<RepositoryReport[]>([])
    const [loading, setLoading] = useState(true)

    useEffect(() => {
        const loadReports = async () => {
            const repositoryReports = await loadRepositoryReports()
            const sortedRepositories = [...repositoryReports].sort((first, second) => {
                const severityDiff = severityPriority[second.severity] - severityPriority[first.severity]
                if (severityDiff !== 0) return severityDiff
                const scoreDiff = second.highestCveScore - first.highestCveScore
                if (scoreDiff !== 0) return scoreDiff
                return first.repositoryName.localeCompare(second.repositoryName)
            })

            setRepositories(sortedRepositories)
            setLoading(false)
        }

        loadReports().catch(() => {
            setRepositories([])
            setLoading(false)
        })
    }, [])

    return <div className="flex justify-center">
        <Container className="">

            <div>
                <h1 className="text-5xl font-normal py-6">
                    OpenMRS Dependency Vulnerability Report
                </h1>

                <h2 className="text-md"> A summary of known security vulnerabilities detected across OpenMRS repositories by automated dependency scanning. Each repository lists its vulnerable dependencies, severity levels, and recommended fix versions to help maintainers prioritize upgrades. </h2>
            </div>

            <div className="flex flex-col gap-4 pt-10">
                {loading && <div className="text-sm text-neutral-500">Loading vulnerability reports...</div>}
                {!loading && repositories.map((repository) => (
                    <RepositoryCard key={repository.repositoryName} repository={repository} />
                ))}
            </div>

        </Container>
    </div>
}