import { useMemo, useState, useEffect } from 'react'
import {
  ShieldAlert, AlertTriangle, ShieldCheck,
  Search, RefreshCw, Database, Activity
} from 'lucide-react'

import Sidebar from './components/Sidebar'
import Header from './components/Header'
import StatCard from './components/StatCard'
import SeverityChart from './components/SeverityChart'
import ProductChart from './components/ProductChart'
import VulnerabilityTable from './components/VulnerabilityTable'
import VulnerabilityDetails from './components/VulnerabilityDetails'
import { useVulnData } from './hooks/useVulnData'
import VersionExplorer from './components/VersionExplorer'
import ProjectScanner from './components/ProjectScanner'
import GitHubMonitoring from './components/GitHubMonitoring'

export default function App() {
  const {
    vulnerabilities,
    products,
    loading,
    error,
    live,
    lastUpdated,
    syncing,
    refresh,
    runSync,
  } = useVulnData()

  const [page, setPage] = useState('overview')
  const [selected, setSelected] = useState(null)
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('ALL')
  const [product, setProduct] = useState('ALL')
  const [kevOnly, setKevOnly] = useState(false)

  const stats = useMemo(() => ({
    total: vulnerabilities.length,
    critical: vulnerabilities.filter(v => v.severity === 'CRITICAL').length,
    high: vulnerabilities.filter(v => v.severity === 'HIGH').length,
    kev: vulnerabilities.filter(v => v.kev).length,
  }), [vulnerabilities])

  const filtered = useMemo(() => {
    return vulnerabilities.filter((v) => {
      const term = search.toLowerCase()

      const matchesSearch =
        !term ||
        v.cveId.toLowerCase().includes(term) ||
        v.title.toLowerCase().includes(term) ||
        v.description.toLowerCase().includes(term) ||
        v.productName.toLowerCase().includes(term)

      const matchesSeverity =
        severity === 'ALL' || v.severity === severity

      const matchesProduct =
        product === 'ALL' || v.productName === product

      const matchesKev = !kevOnly || v.kev

      return matchesSearch && matchesSeverity && matchesProduct && matchesKev
    })
  }, [vulnerabilities, search, severity, product, kevOnly])

  const resetFilters = () => {
    setSearch('')
    setSeverity('ALL')
    setProduct('ALL')
    setKevOnly(false)
  }

  const handleSync = async () => {
    await runSync()
    setPage('overview')
  }

  return (
    <div className="app-shell">
      <Sidebar page={page} setPage={setPage} />

      <main className="main-area">
        <Header
          page={page}
          live={live}
          lastUpdated={lastUpdated}
          onRefresh={refresh}
          syncing={syncing}
        />

        <div className="content-area">
          {error && (
            <div className="error-banner">
              <AlertTriangle size={17} />
              <span>{error}</span>
              <button onClick={refresh}>Retry</button>
            </div>
          )}

          {loading ? (
            <div className="loading-screen">
              <RefreshCw className="spin" size={25} />
              <p>Loading VulnWatch data...</p>
            </div>
          ) : (
            <>
              {page === 'versions' && (
                <VersionExplorer />
              )}
              {page === 'project-scanner' && (
                <ProjectScanner />
              )}
              {page === 'github-monitoring' && (
                <GitHubMonitoring />
              )}
              {page === 'overview' && (
                <>
                  <div className="welcome-row">
                    <div>
                      <div className="eyebrow">SECURITY COMMAND CENTER</div>
                      <h1>Threat Intelligence Dashboard</h1>
                      <p>Monitoring Tomcat 9, PostgreSQL 16</p>
                    </div>

                    <button
                      className="primary-button"
                      onClick={handleSync}
                      disabled={syncing}
                    >
                      <RefreshCw
                        size={16}
                        className={syncing ? 'spin' : ''}
                      />
                      {syncing ? 'Syncing...' : 'Run Sync'}
                    </button>
                    <button
                      className="secondary-button"
                      onClick={() => setPage('versions')}
                    >
                      Version Explorer
                    </button>
                  </div>

                  <div className="stats-grid">
                    <StatCard
                      title="Total Vulnerabilities"
                      value={stats.total}
                      subtitle="Collected vulnerability records"
                      icon={ShieldAlert}
                      color="blue"
                    />

                    <StatCard
                      title="Critical Vulnerabilities"
                      value={stats.critical}
                      subtitle="Highest severity"
                      icon={AlertTriangle}
                      color="red"
                    />

                    <StatCard
                      title="High Severity"
                      value={stats.high}
                      subtitle="High-priority findings"
                      icon={Activity}
                      color="orange"
                    />

                    <StatCard
                      title="Actively Exploited"
                      value={stats.kev}
                      subtitle="Present in CISA KEV"
                      icon={ShieldCheck}
                      color="green"
                    />
                  </div>

                  <div className="charts-grid">
                    <SeverityChart vulnerabilities={vulnerabilities} />
                    <ProductChart vulnerabilities={vulnerabilities} />
                  </div>

                  <div className="quick-info-grid">
                    <div className="quick-info-card">
                      <Database size={19} />
                      <div>
                        <strong>{products.length} Products Monitored</strong>
                        <p>Tracked by the ingestion service</p>
                      </div>
                    </div>
                  </div>

                  <VulnerabilityTable
                    vulnerabilities={[...vulnerabilities]
                      .sort((a, b) =>
                        new Date(b.publishedAt || 0) -
                        new Date(a.publishedAt || 0)
                      )
                      .slice(0, 10)}
                    onSelect={setSelected}
                    compact
                  />
                </>
              )}

              {page === 'vulnerabilities' && (
                <>
                  <div className="welcome-row">
                    <div>
                      <div className="eyebrow">VULNERABILITY MANAGEMENT</div>
                      <h1>Vulnerability Explorer</h1>
                      <p>Search and filter all collected vulnerability records</p>
                    </div>
                  </div>

                  <div className="filter-panel">
                    <div className="search-field">
                      <Search size={17} />
                      <input
                        value={search}
                        onChange={e => setSearch(e.target.value)}
                        placeholder="Search CVE, title, description or product..."
                      />
                    </div>

                    <select
                      value={severity}
                      onChange={e => setSeverity(e.target.value)}
                    >
                      <option value="ALL">All severities</option>
                      <option value="CRITICAL">Critical</option>
                      <option value="HIGH">High</option>
                      <option value="MEDIUM">Medium</option>
                      <option value="LOW">Low</option>
                    </select>

                    <select
                      value={product}
                      onChange={e => setProduct(e.target.value)}
                    >
                      <option value="ALL">All products</option>
                      {products.map(p => (
                        <option key={p} value={p}>{p}</option>
                      ))}
                    </select>

                    <label className="kev-filter">
                      <input
                        type="checkbox"
                        checked={kevOnly}
                        onChange={e => setKevOnly(e.target.checked)}
                      />
                      CISA KEV only
                    </label>

                    <button className="text-button" onClick={resetFilters}>
                      Clear filters
                    </button>
                  </div>

                  <VulnerabilityTable
                    vulnerabilities={filtered}
                    onSelect={setSelected}
                  />
                </>
              )}
            </>
          )}
        </div>
      </main>

      {selected && (
        <VulnerabilityDetails
          item={selected}
          onClose={() => setSelected(null)}
        />
      )}
    </div>
  )
}
