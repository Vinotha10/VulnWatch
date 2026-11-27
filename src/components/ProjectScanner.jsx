import { useState, useEffect, useRef } from 'react'
import { FolderSearch, Search, RefreshCw, AlertTriangle, ShieldCheck } from 'lucide-react'
import api from '../api/vulnApi'

export default function ProjectScanner() {
  const [repositoryUrl, setRepositoryUrl] = useState('')
  const [repositoryResult, setRepositoryResult] = useState(null)
  const [localDetection, setLocalDetection] = useState(null)
  const lastLocalDetectionAt = useRef(null)
  const [selectedVersions, setSelectedVersions] = useState({
    tomcat: '',
    postgresql: '',
  })
  const [scanResults, setScanResults] = useState({})
  const [scanningRepository, setScanningRepository] = useState(false)
  const [scanningProduct, setScanningProduct] = useState('')
  const [error, setError] = useState('')

  useEffect(() => {
    const fetchLocalDetection = async () => {
      try {
        const response = await api.get('/project-scan/local-detection')

        if (
          response.status === 200 &&
          response.data.detectedAt !== lastLocalDetectionAt.current
        ) {
          lastLocalDetectionAt.current = response.data.detectedAt

          setLocalDetection(response.data)

          setSelectedVersions({
            tomcat: response.data.detectedVersions?.tomcat?.[0] || '',
            postgresql: response.data.detectedVersions?.postgresql?.[0] || '',
          })

          setScanResults({})
        }
      } catch (err) {
        console.error('Local project detection fetch failed:', err)
      }
    }

    fetchLocalDetection()

    const interval = setInterval(fetchLocalDetection, 3000)

    return () => clearInterval(interval)
  }, [])

  const scanRepository = async () => {
    if (!repositoryUrl.trim()) {
      setError('Please enter a GitHub repository URL.')
      return
    }

    try {
      setError('')
      setRepositoryResult(null)
      setScanResults({})
      setScanningRepository(true)

      const response = await api.post('/project-scan/repository', {
        repositoryUrl: repositoryUrl.trim(),
      })

      const detection = response.data.versionDetection

      setRepositoryResult(response.data)

      setSelectedVersions({
        tomcat:
          detection?.tomcat?.status === 'DETECTED'
            ? detection.tomcat.versions?.[0] || ''
            : '',
        postgresql:
          detection?.postgresql?.status === 'DETECTED'
            ? detection.postgresql.versions?.[0] || ''
            : '',
      })
    } catch (err) {
      setError(
        err.response?.data?.error ||
        err.message ||
        'Repository scan failed.'
      )
    } finally {
      setScanningRepository(false)
    }
  }

  const scanVulnerabilities = async (product) => {
    const version =selectedVersions[product] ||localDetection?.detectedVersions?.[product]?.[0] ||''

    if (!version) {
      setError(`Select a ${product} version first.`)
      return
    }

    try {
      setError('')
      setScanningProduct(product)

      const response = await api.post('/project-scan/vulnerabilities', {
        product,
        version,
      })

      setScanResults(previous => ({
        ...previous,
        [product]: response.data,
      }))
    } catch (err) {
      setError(
        err.response?.data?.error ||
        err.message ||
        `Unable to scan ${product} vulnerabilities.`
      )
    } finally {
      setScanningProduct('')
    }
  }
  const scanLocalVulnerabilities = async (product) => {
  const versions = localDetection?.detectedVersions?.[product] || []
  const version = selectedVersions[product]

  if (!version) {
    setError(`Select a detected ${product} version first.`)
    return
  }

  try {
    setError('')
    setScanningProduct(product)

    const response = await api.post('/project-scan/vulnerabilities', {
      product,
      version,
    })

    setScanResults(previous => ({
      ...previous,
      [product]: response.data,
    }))
  } catch (err) {
    setError(
      err.response?.data?.error ||
      err.message ||
      `Unable to scan ${product} vulnerabilities.`
    )
  } finally {
    setScanningProduct('')
  }
}

  const renderDetection = (product, label) => {
    const detection = repositoryResult?.versionDetection?.[product]

    if (!detection) return null

    const versions = detection.versions || []
    const selectedVersion = selectedVersions[product]
    const result = scanResults[product]

    return (
      <section className="scanner-product-card" key={product}>
        <div className="scanner-card-heading">
          <div>
            <h3>{label}</h3>
            <span className={`neutral-badge`}>
              {detection.status.replaceAll('_', ' ')}
            </span>
          </div>
        </div>

        {detection.status === 'NOT_DETECTED' ? (
          <p className="scanner-muted">
            No version detected in the inspected repository files.
            You can enter a version manually below.
          </p>
        ) : (
          <>
            <label className="scanner-label">
              Detected version
            </label>

            <select
              value={selectedVersion}
              onChange={e => {
                setSelectedVersions(previous => ({
                  ...previous,
                  [product]: e.target.value,
                }))
                setScanResults(previous => ({
                  ...previous,
                  [product]: null,
                }))
              }}
              className="scanner-input"
            >
              <option value="">Select a version</option>
              {versions.map(version => (
                <option key={version} value={version}>
                  {version}
                </option>
              ))}
            </select>

            {detection.evidence?.length > 0 && (
              <div className="scanner-evidence">
                <strong>Detection evidence</strong>
                {detection.evidence.map((item, index) => (
                  <div key={`${item.file}-${index}`}>
                    <span>{item.version}</span>
                    <small>{item.source}</small>
                    <small>{item.file}</small>
                  </div>
                ))}
              </div>
            )}

            {detection.status === 'NEEDS_CONFIRMATION' && (
              <p className="scanner-warning">
                Multiple versions were found. Confirm the correct
                deployed version before scanning.
              </p>
            )}
          </>
        )}

        <div className="scanner-manual-entry">
          <label className="scanner-label">
            Or enter version manually
          </label>
          <input
            className="scanner-input"
            placeholder="Example: 9.0.100 or 16.4"
            value={selectedVersion}
            onChange={e => {
              setSelectedVersions(previous => ({
                ...previous,
                [product]: e.target.value,
              }))
              setScanResults(previous => ({
                ...previous,
                [product]: null,
              }))
            }}
          />
        </div>

        <button
          className="primary-button"
          disabled={!selectedVersion || scanningProduct !== ''}
          onClick={() => scanVulnerabilities(product)}
        >
          {scanningProduct === product ? (
            <>
              <RefreshCw size={15} className="spin" />
              Scanning...
            </>
          ) : (
            <>
              <Search size={15} />
              Check vulnerabilities
            </>
          )}
        </button>

        {result && (
          <div className="scanner-result-summary">
            <h4>
              Results for {label} {result.version}
            </h4>
            <div className="scanner-counts">
              <div>
                <strong>{result.affectedCount}</strong>
                <span>Confirmed affected</span>
              </div>
              <div>
                <strong>{result.unverifiedCount}</strong>
                <span>Unverified</span>
              </div>
              <div>
                <strong>{result.notAffectedCount}</strong>
                <span>Not affected</span>
              </div>
            </div>

            <VulnerabilityResults
              title="Confirmed vulnerabilities"
              items={result.vulnerabilities || []}
            />

            <VulnerabilityResults
              title="Unverified candidates"
              items={result.unverifiedCandidates || []}
            />
          </div>
        )}
      </section>
    )
  }

  return (
    <div className="project-scanner">
      <div className="welcome-row">
        <div>
          <div className="eyebrow">PROJECT SECURITY ANALYSIS</div>
          <h1>Project Scanner</h1>
          <p>
            Inspect a public GitHub repository for Apache Tomcat
            and PostgreSQL versions.
          </p>
        </div>
      </div>

      <div className="panel scanner-repository-panel">
        <div className="scanner-title">
          <FolderSearch size={20} />
          <h3>GitHub Repository</h3>
        </div>

        <div className="scanner-repository-input">
          <input
            className="scanner-input"
            value={repositoryUrl}
            onChange={e => setRepositoryUrl(e.target.value)}
            placeholder="https://github.com/owner/repository"
          />

          <button
            className="primary-button"
            onClick={scanRepository}
            disabled={scanningRepository}
          >
            {scanningRepository ? (
              <>
                <RefreshCw size={15} className="spin" />
                Inspecting...
              </>
            ) : (
              <>
                <Search size={15} />
                Scan Repository
              </>
            )}
          </button>
        </div>

        <p className="scanner-muted">
          Only repository files are inspected. No project code is executed.
        </p>
      </div>

      {localDetection && (
  <div className="panel">
    <div className="scanner-title">
      <ShieldCheck size={20} />
      <h3>VS Code Project: {localDetection.projectName}</h3>
    </div>

    <p className="scanner-muted">
      Detected automatically by the VulnWatch VS Code extension.
    </p>

    <div className="scanner-products-grid">
      {['tomcat', 'postgresql'].map(product => {
        const label = product === 'tomcat'
          ? 'Apache Tomcat'
          : 'PostgreSQL'

        const versions =
          localDetection.detectedVersions?.[product] || []

        if (versions.length === 0) return null

        return (
          <section className="scanner-product-card" key={product}>
            <h3>{label}</h3>

            <label className="scanner-label">
              Detected version
            </label>

            {versions.length > 1 ? (
              <select
                className="scanner-input"
                value={selectedVersions[product]}
                onChange={e => {
                  setSelectedVersions(previous => ({
                    ...previous,
                    [product]: e.target.value,
                  }))
                  setScanResults(previous => ({
                    ...previous,
                    [product]: null,
                  }))
                }}
              >
                <option value="">Confirm version</option>
                {versions.map(version => (
                  <option key={version} value={version}>
                    {version}
                  </option>
                ))}
              </select>
            ) : (
              <p className="scanner-muted">
                {versions[0]}
              </p>
            )}

            <label className="scanner-label">
              Correct detected version if necessary
            </label>

            <input
              className="scanner-input"
              value={selectedVersions[product]}
              placeholder="Correct version"
              onChange={e => {
                setSelectedVersions(previous => ({
                  ...previous,
                  [product]: e.target.value,
                }))
                setScanResults(previous => ({
                  ...previous,
                  [product]: null,
                }))
              }}
            />

            <button
              className="primary-button"
              disabled={
                !selectedVersions[product] ||
                scanningProduct !== ''
              }
              onClick={() => scanLocalVulnerabilities(product)}
            >
              {scanningProduct === product ? (
                <>
                  <RefreshCw size={15} className="spin" />
                  Scanning...
                </>
              ) : (
                <>
                  <Search size={15} />
                  Check vulnerabilities
                </>
              )}
            </button>

            {scanResults[product] && (
              <div className="scanner-result-summary">
                <h4>
                  Results for {label} {scanResults[product].version}
                </h4>

                <div className="scanner-counts">
                  <div>
                    <strong>{scanResults[product].affectedCount}</strong>
                    <span>Confirmed affected</span>
                  </div>
                  <div>
                    <strong>{scanResults[product].unverifiedCount}</strong>
                    <span>Unverified</span>
                  </div>
                  <div>
                    <strong>{scanResults[product].notAffectedCount}</strong>
                    <span>Not affected</span>
                  </div>
                </div>

                <VulnerabilityResults
                  title="Confirmed vulnerabilities"
                  items={scanResults[product].vulnerabilities || []}
                />

                <VulnerabilityResults
                  title="Unverified candidates"
                  items={scanResults[product].unverifiedCandidates || []}
                />
              </div>
            )}
          </section>
        )
      })}
    </div>
  </div>
)}
      {error && (
        <div className="error-banner">
          <AlertTriangle size={17} />
          <span>{error}</span>
        </div>
      )}

      {repositoryResult && (
        <>
          <div className="scanner-repository-info">
            <ShieldCheck size={18} />
            <div>
              <strong>{repositoryResult.repository}</strong>
              <p>
                Branch: {repositoryResult.defaultBranch} ·
                Files inspected: {
                  repositoryResult.versionDetection?.filesInspected ?? 0
                }
              </p>
            </div>
          </div>

          <div className="scanner-products-grid">
            {renderDetection('tomcat', 'Apache Tomcat')}
            {renderDetection('postgresql', 'PostgreSQL')}
          </div>
        </>
      )}
    </div>
  )
}

function VulnerabilityResults({ title, items }) {
  return (
    <div className="scanner-vulnerability-list">
      <h4>{title} ({items.length})</h4>

      {items.length === 0 ? (
        <p className="scanner-muted">No records in this category.</p>
      ) : (
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>CVE ID</th>
                <th>Severity</th>
                <th>CVSS</th>
                <th>Assessment</th>
              </tr>
            </thead>
            <tbody>
              {items.map(item => (
                <tr key={item.cveId}>
                  <td>
                    <strong className="cve-id">{item.cveId}</strong>
                    <div className="table-description">
                      {item.description}
                    </div>
                  </td>
                  <td>{item.severity}</td>
                  <td>{item.cvssScore ?? 'N/A'}</td>
                  <td>{item.assessmentStatus || 'UNKNOWN'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
