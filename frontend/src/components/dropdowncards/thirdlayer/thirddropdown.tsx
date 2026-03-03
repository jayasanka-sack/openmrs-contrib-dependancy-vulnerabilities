import { IconArrowNarrowUp } from "@tabler/icons-react"
import { Badge } from "../../badge"

import { cn } from "../../../lib/utils"
import type { CVEMetricRow } from "../../../types/vulnerability"

export const ThirdDropdown = ({ rows }: { rows: CVEMetricRow[] }) => {

    return <div className="">

        <div className="grid grid-cols-7 py-4 bg-neutral-200 shadow-sm">
            <div className="font-semibold text-black text-sm px-4 ">CVE ID</div>
            <div className="font-semibold text-black text-sm px-4 flex justify-between items-center">

                <h1>Severity</h1>

                <button >

                    <IconArrowNarrowUp className={cn("size-4")} />

                </button>



            </div>
            <div className="font-semibold text-black text-sm px-4 ">Score</div>
            <div className="font-semibold text-black text-sm px-4 ">Description</div>
            <div className="font-semibold text-black text-sm px-4 ">Affected Versions</div>
            <div className="font-semibold text-black text-sm px-4 ">Fixed In</div>
            <div className="font-semibold text-black text-sm px-4 ">CWE</div>


        </div>

        {rows.map((row, index) =>
            <div key={index} className="grid grid-cols-7 py-4 border-b border-neutral-200">
                <div className="px-4">{row.cveId}</div>
                <div className="px-4"><Badge Severity={row.severity} /></div>
                <div className="px-4">{row.score}</div>
                <div className="px-4">{row.description}</div>
                <div className="px-4">{row.affectedVersions}</div>
                <div className="px-4">{row.fixedIn}</div>
                <div className="px-4">{row.cwe}</div>

            </div>
        )}



    </div>
}



