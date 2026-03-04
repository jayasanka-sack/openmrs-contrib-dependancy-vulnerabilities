// Minimal plain JS implementation preserving logic and behavior
// Fetch, transform, compute, render

const REPO_PATHS = [
  { path: '/public/data/openmrs-core.json', name: 'openmrs-core' },
  { path: '/public/data/openmrs-module-billing.json', name: 'openmrs-module-billing' },
  { path: '/public/data/openmrs-module-idgen.json', name: 'openmrs-module-idgen' }
]

function severityLabelFromScore(score) {
  if (!Number.isFinite(score) || score <= 0) return 'None'
  if (score < 4) return 'Low'
  if (score < 7) return 'Medium'
  if (score < 9) return 'High'
  return 'Critical'
}

function extractVersions(text) {
  const regex = /(?:^|[\s(>@])v?(\d+(?:\.\d+){1,3})\b/g
  const out = new Set()
  let m
  while ((m = regex.exec(String(text))) !== null) out.add(m[1])
  return Array.from(out)
}

function transformReportToRepo(report, repoName) {
  const vulns = Array.isArray(report?.vulnerabilities) ? report.vulnerabilities : []
  const byDep = new Map()
  for (const v of vulns) {
    const name = String(v?.location?.dependency?.package?.name ?? 'unknown')
    const version = String(v?.location?.dependency?.version ?? '—')
    const key = `${name}@${version}`
    const links = Array.isArray(v?.links) ? v.links : []
    const exploit = links.some(l => typeof l?.name === 'string' && l.name.toUpperCase().includes('EXPLOIT'))
    const desc = String(v?.description ?? '')
    const fixedIn = Array.from(new Set([
      ...extractVersions(desc),
      ...links.map(l => l?.name ?? '').flatMap(extractVersions),
      ...links.map(l => l?.url ?? '').flatMap(extractVersions)
    ]))
    const cve = {
      id: String(v?.id ?? v?.name ?? 'UNKNOWN-CVE'),
      score: (() => {
        const s = String(v?.severity ?? '').toLowerCase()
        if (s === 'critical') return 9.5
        if (s === 'high') return 8
        if (s === 'medium') return 5.5
        if (s === 'low') return 3
        return 0
      })(),
      description: desc,
      fixedIn,
      exploit
    }
    if (!byDep.has(key)) byDep.set(key, { name, version, cves: [cve] })
    else byDep.get(key).cves.push(cve)
  }
  return { repoName, dependencies: Array.from(byDep.values()) }
}

function coerceVersion(v) {
  // take first x.y.z like sequence; fallback to digits-only
  const m = /(\d+(?:\.\d+){0,3})/.exec(String(v))
  return m ? m[1] : null
}

function compareVersionsDesc(a, b) {
  const pa = String(a).split('.').map(n => parseInt(n, 10))
  const pb = String(b).split('.').map(n => parseInt(n, 10))
  const len = Math.max(pa.length, pb.length)
  for (let i = 0; i < len; i++) {
    const da = pa[i] ?? 0
    const db = pb[i] ?? 0
    if (da !== db) return db - da
  }
  return 0
}

function computeDependencySeverity(dep) {
  const scores = (dep.cves ?? []).map(c => c.score).filter(Number.isFinite)
  const max = scores.length ? Math.max(...scores) : 0
  return { score: max, label: severityLabelFromScore(max) }
}

function computeExploit(dep) {
  const yes = (dep.cves ?? []).some(c => c.exploit === true)
  return yes ? 'Yes' : '—'
}

function normalizeFixedIn(list) {
  return Array.from(new Set((list ?? []).map(coerceVersion).filter(Boolean)))
}

function computeFixVersion(dep) {
  const cves = dep.cves ?? []
  if (!cves.length) return { fixVersion: null, fixesAll: true }
  const sets = cves.map(c => normalizeFixedIn(c.fixedIn))
  if (sets.some(s => s.length === 0)) return { fixVersion: null, fixesAll: false }
  let intersection = sets[0]
  for (let i = 1; i < sets.length; i++) {
    const s = new Set(sets[i])
    intersection = intersection.filter(v => s.has(v))
    if (!intersection.length) return { fixVersion: null, fixesAll: false }
  }
  const highest = intersection.sort(compareVersionsDesc)[0] ?? null
  return { fixVersion: highest, fixesAll: !!highest }
}

function computeRepoSeverity(deps) {
  const max = (deps ?? []).reduce((m, d) => Math.max(m, computeDependencySeverity(d).score), 0)
  return { score: max, label: severityLabelFromScore(max) }
}

function sortRepos(repos, by) {
  const decorated = repos.map(r => ({ repo: r, sev: computeRepoSeverity(r.dependencies) }))
  if (by === 'name') return decorated.sort((a, b) => a.repo.repoName.localeCompare(b.repo.repoName)).map(d => d.repo)
  return decorated.sort((a, b) => b.sev.score - a.sev.score || a.repo.repoName.localeCompare(b.repo.repoName)).map(d => d.repo)
}

function sortDependencies(deps, by) {
  const decorated = deps.map(d => ({ dep: d, sev: computeDependencySeverity(d) }))
  if (by === 'name') return decorated.sort((a, b) => a.dep.name.localeCompare(b.dep.name)).map(d => d.dep)
  return decorated.sort((a, b) => b.sev.score - a.sev.score || a.dep.name.localeCompare(b.dep.name)).map(d => d.dep)
}

async function fetchJson(path) {
  const res = await fetch(path)
  if (!res.ok) throw new Error(`Failed to load ${path}`)
  return await res.json()
}

function pill(label) {
  const span = document.createElement('span')
  span.className = `pill ${label}`
  span.setAttribute('role', 'status')
  span.setAttribute('aria-label', `Severity ${label}`)
  span.textContent = label
  return span
}

function renderRepos(repos) {
  const container = document.getElementById('repos')
  container.innerHTML = ''
  const sortSelect = document.getElementById('repo-sort')
  const sortedRepos = sortRepos(repos, sortSelect.value)
  for (const repo of sortedRepos) {
    const sev = computeRepoSeverity(repo.dependencies)
    const card = document.createElement('div')
    card.className = 'card'
    const head = document.createElement('div')
    head.className = 'card-head'
    const left = document.createElement('div')
    left.className = 'repo-title'
    const toggle = document.createElement('button')
    toggle.className = 'toggle'
    toggle.textContent = '▸'
    toggle.setAttribute('aria-expanded', 'false')
    // content will be defined later; we defer binding until after content exists
    toggle.addEventListener('keydown', e => {
      if (e.key === ' ' || e.key === 'Enter') {
        e.preventDefault(); toggle.click()
      }
    })
    const title = document.createElement('h2')
    title.textContent = repo.repoName
    const pillEl = pill(sev.label)
    const count = document.createElement('span')
    count.className = 'repo-meta'
    count.textContent = `${repo.dependencies.length} dependencies`
    left.append(toggle, title, pillEl, count)
    // Right-side dependency sort controls
    const right = document.createElement('div')
    right.className = 'controls'
    const depLabel = document.createElement('label')
    depLabel.textContent = 'Sort dependencies'
    const depSelect = document.createElement('select')
    depSelect.setAttribute('aria-label', 'Sort dependencies')
    ;[
      { v: 'severity', t: 'Severity desc' },
      { v: 'highestCveScore', t: 'Highest CVE score' },
      { v: 'name', t: 'Name A–Z' }
    ].forEach(opt => {
      const o = document.createElement('option')
      o.value = opt.v
      o.textContent = opt.t
      depSelect.appendChild(o)
    })
    right.append(depLabel, depSelect)
    head.append(left, right)
    const content = document.createElement('div')
    content.className = 'hidden'
    // bind repo toggle after content exists
    toggle.addEventListener('click', () => {
      const open = content.classList.toggle('hidden') === false
      toggle.textContent = open ? '▾' : '▸'
      toggle.setAttribute('aria-expanded', String(open))
    })
    function buildDeps(depSort) {
      content.innerHTML = ''
      const table = document.createElement('table')
      table.className = 'table'
      const thead = document.createElement('thead')
      thead.innerHTML = `
        <tr>
          <th class="pl">Dependency</th>
          <th>Version</th>
          <th>Severity</th>
          <th>CVEs</th>
          <th>Exploit?</th>
          <th>Fix Version</th>
        </tr>
      `
      const tbody = document.createElement('tbody')
      const depsSorted = sortDependencies(repo.dependencies, depSort)
      for (const dep of depsSorted) {
        const tr = document.createElement('tr')
        const tdDep = document.createElement('td')
        tdDep.className = 'pl'
        const depToggle = document.createElement('button')
        depToggle.className = 'toggle'
        depToggle.textContent = '▸'
        depToggle.setAttribute('aria-expanded', 'false')
        const nameSpan = document.createElement('span')
        nameSpan.textContent = dep.name
        tdDep.append(depToggle, nameSpan)
        const tdVer = document.createElement('td'); tdVer.textContent = dep.version
        const tdSev = document.createElement('td'); tdSev.append(pill(computeDependencySeverity(dep).label))
        const tdCount = document.createElement('td'); tdCount.textContent = String(dep.cves?.length ?? 0)
        const tdExploit = document.createElement('td'); tdExploit.textContent = computeExploit(dep)
        const fix = computeFixVersion(dep)
        const tdFix = document.createElement('td'); tdFix.textContent = fix.fixVersion ?? '—'
        tr.append(tdDep, tdVer, tdSev, tdCount, tdExploit, tdFix)
        tbody.appendChild(tr)
        // CVE detail row
        const detailTr = document.createElement('tr')
        const detailTd = document.createElement('td')
        detailTd.colSpan = 6
        const detailBox = document.createElement('div')
        detailBox.className = 'hidden'
        const cveTable = document.createElement('table')
        cveTable.className = 'table cve-table'
        const cveThead = document.createElement('thead')
        cveThead.innerHTML = `
          <tr>
            <th class="pl">CVE ID</th>
            <th>Score</th>
            <th>Description</th>
            <th>Fixed In</th>
          </tr>
        `
        const cveTbody = document.createElement('tbody')
        const cves = (dep.cves ?? []).slice().sort((a, b) => b.score - a.score)
        for (const c of cves) {
          const r = document.createElement('tr')
          const cId = document.createElement('td')
          cId.className = 'pl'
          const a = document.createElement('a')
          a.href = `https://nvd.nist.gov/vuln/detail/${c.id}`
          a.target = '_blank'
          a.rel = 'noreferrer'
          a.textContent = c.id
          cId.append(a, document.createElement('br'), pill(severityLabelFromScore(c.score)))
          const cScore = document.createElement('td'); cScore.textContent = String(c.score)
          const cDesc = document.createElement('td'); cDesc.textContent = c.description
          const cFixed = document.createElement('td')
          const fixedList = normalizeFixedIn(c.fixedIn)
          if (fixedList.length) fixedList.forEach(v => {
            const s = document.createElement('span'); s.className = 'pill-lite'; s.textContent = v; cFixed.appendChild(s)
          })
          else cFixed.textContent = '—'
          r.append(cId, cScore, cDesc, cFixed)
          cveTbody.appendChild(r)
        }
        cveTable.append(cveThead, cveTbody)
        detailBox.appendChild(cveTable)
        detailTd.appendChild(detailBox)
        detailTr.appendChild(detailTd)
        tbody.appendChild(detailTr)
        // toggle behavior
        depToggle.addEventListener('click', () => {
          const open = detailBox.classList.toggle('hidden') === false
          depToggle.textContent = open ? '▾' : '▸'
          depToggle.setAttribute('aria-expanded', String(open))
        })
        depToggle.addEventListener('keydown', e => {
          if (e.key === ' ' || e.key === 'Enter') { e.preventDefault(); depToggle.click() }
        })
      }
      table.append(thead, tbody)
      content.appendChild(table)
    }
    // initial build and wire sorting
    buildDeps(depSelect.value)
    depSelect.addEventListener('change', e => buildDeps(e.target.value))
    container.appendChild(card)
    card.append(head, content)
  }
}

async function start() {
  const errorBox = document.getElementById('error')
  try {
    const reports = await Promise.all(REPO_PATHS.map(p => fetchJson(p.path).then(j => transformReportToRepo(j, p.name))))
    renderRepos(reports)
    document.getElementById('repo-sort').addEventListener('change', () => renderRepos(reports))
  } catch (e) {
    errorBox.textContent = String(e)
  }
}

start()
