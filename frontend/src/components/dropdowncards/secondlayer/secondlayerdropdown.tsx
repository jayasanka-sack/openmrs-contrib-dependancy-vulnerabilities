import { IconArrowNarrowUp, IconChevronDown } from "@tabler/icons-react"
import { useState } from "react"
import { Badge } from "../../badge"

import { cn } from "../../../lib/utils"
import { ThirdDropdown } from "../thirdlayer/thirddropdown"
import type { DependencyRow } from "../../../types/vulnerability"





export const Secondlayerdropdown = ({ rows }: { rows: DependencyRow[] }) => {

    const [openRowIndex, setOpenRowIndex] = useState<number | null>(null)

    const toggleRow = (index: number) => {

        setOpenRowIndex(openRowIndex === index ? null : index)

    }




    return <div className="">

        <div className="grid grid-cols-10 py-4 bg-neutral-200 shadow-sm">

            <div className="font-semibold text-black text-sm px-4 col-span-2">Dependency</div>
            <div className="font-semibold text-black text-sm px-4 col-span-2 justify-center ">Version</div>
            <div className="font-semibold text-black text-sm px-4 col-span-2 justify-center ">Severity</div>
            <div className="font-semibold text-black text-sm px-4 col-span-1">CVEs</div>
            <div className="font-semibold text-black text-sm px-4 col-span-1">Exploit?</div>
            <div className="font-semibold text-black text-sm px-4 col-span-2">Fix Version</div>


        </div>

        {rows.map((row, index) => <div key={index} className="flex flex-col">
            <div className="grid grid-cols-10 py-4 border-b border-neutral-200" >
                <div className="px-2 flex gap-4 items-center col-span-2">

                    <button onClick={() => toggleRow(index)}>
                        <IconChevronDown
                            className={cn(
                                "size-4 text-gray-500 transition-transform",
                                openRowIndex === index && "rotate-180"
                            )}
                        />
                    </button>
                    {row.dependency}
                </div>
                <div className="px-4 col-span-2">{row.version}</div>
                <div className="px-4 col-span-2"><Badge Severity={row.severity} /></div>
                <div className="px-4 col-span-1">{row.cves}</div>
                <div className="px-4 col-span-1">{row.exploit}</div>
                <div className="px-4 col-span-2">{row.fixVersion}</div>
            </div>
            {openRowIndex === index && <ThirdDropdown rows={row.cveRows} />}

        </div>




        )}



    </div >
}



