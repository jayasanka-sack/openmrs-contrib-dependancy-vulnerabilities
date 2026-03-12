import { IconChevronDown } from "@tabler/icons-react"
import { useState } from "react"
import { cn } from "../../../lib/utils"
import { Secondlayerdropdown } from "../secondlayer/secondlayerdropdown"
import { Badge } from "../../badge"
import type { RepositoryReport } from "../../../types/vulnerability"

export const RepositoryCard = ({ repository }: { repository: RepositoryReport }) => {

    const [isOpen, setIsOpen] = useState(false)



    return <div className="max-w-full w-full">
        <div

            className="py-8 bg-white border border-neutral-200 shadow-sm cursor-pointer">

            <div className="px-4 flex justify-between items-center">
                <div className="flex items-center gap-2">
                    <h1 className="font-semibold text-lg text-gray-500">{repository.repositoryName}</h1>
                    <Badge Severity={repository.severity} />
                </div>
                <button onClick={() => setIsOpen(c => !c)}>
                    <IconChevronDown className={cn("size-4 text-gray-500 transition-transform", isOpen && "rotate-180")} />
                </button>

            </div>

            {isOpen && <div className="py-6">
                <Secondlayerdropdown rows={repository.dependencies} />

            </div>}
        </div>
    </div>
}

