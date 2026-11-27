import { useState, useEffect } from 'react'
import { vulnApi } from '../api/vulnApi'

const statusColors = {
  AFFECTED: {
    background: '#fee2e2',
    color: '#b91c1c',
  },
  NOT_AFFECTED: {
    background: '#dcfce7',
    color: '#15803d',
  },
  UNKNOWN: {
    background: '#fef3c7',
    color: '#a16207',
  },
}

export default function VersionExplorer() {
  const [configuredProducts, setConfiguredProducts] = useState([])
  const [product, setProduct] = useState('')
  const [version, setVersion] = useState('')
  const [productsLoading, setProductsLoading] = useState(true)
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [statusFilter, setStatusFilter] = useState('ALL')
  const [search, setSearch] = useState('')

  useEffect(() => {
    const loadConfiguredProducts = async () => {
      try {
        setProductsLoading(true)
        const response = await fetch('/api/configured-products')

        if (!response.ok) {
          throw new Error(`Could not load configured products (${response.status})`)
        }

        const data = await response.json()
        const items = Array.isArray(data) ? data : []

        setConfiguredProducts(items)

        if (items.length > 0) {
          const firstProduct = items[0]
          setProduct(firstProduct.name || '')
          setVersion(firstProduct.displayVersion || firstProduct.versionStart || '')
        }
      } catch (err) {
        setError(err.message || 'Unable to load configured products.')
      } finally {
        setProductsLoading(false)
      }
    }

    loadConfiguredProducts()
  }, [])

  const selectedProduct = configuredProducts.find((item) => item.name === product)

  const handleProductChange = (e) => {
    const nextProduct = e.target.value
    const selected = configuredProducts.find((item) => item.name === nextProduct)

    setProduct(nextProduct)
    setVersion(selected?.displayVersion || selected?.versionStart || '')
    setResult(null)
    setError('')
  }

  const runAssessment = async () => {
    setLoading(true)
    setError('')
    setResult(null)

    try {
      const data = await vulnApi.assessVersion(product, version)
      setResult(data)
    } catch (err) {
      setError(
        err.response?.data?.error ||
        err.response?.data?.message ||
        err.message ||
        'Unable to assess this version.'
      )
    } finally {
      setLoading(false)
    }
  }

  const rows = (result?.results || []).filter((row) => {
    const item = row.vulnerability || {}
    const term = search.toLowerCase()

    const matchesSearch =
      !term ||
      (item.cveId || '').toLowerCase().includes(term) ||
      (item.title || '').toLowerCase().includes(term) ||
      (item.description || '').toLowerCase().includes(term)

    const matchesStatus =
      statusFilter === 'ALL' || row.status === statusFilter

    return matchesSearch && matchesStatus
  })

  const cardStyle = {
  background: '#111c30',
  border: '1px solid #263750',
  borderRadius: '12px',
  padding: '18px',
  color: '#e2e8f0',
  boxShadow: '0 4px 12px rgba(0, 0, 0, 0.15)',
}

  const inputStyle = {
  width: '100%',
  padding: '11px 12px',
  borderRadius: '8px',
  border: '1px solid #344761',
  background: '#0b1424',
  color: '#e2e8f0',
  fontSize: '14px',
}

  return (
    <div style={{ display: 'grid', gap: '20px' }}>
      <div>
        <div className="eyebrow">VERSION-BASED SECURITY ANALYSIS</div>
        <h1>Version Explorer</h1>
        <p style={{ color: 'var(--text-secondary, #6b7280)' }}>
          Check NVD vulnerability ranges for a selected software version.
        </p>
      </div>

      <section style={cardStyle}>
        <h3 style={{ marginTop: 0 }}>Select product and version</h3>

        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
            gap: '16px',
          }}
        >
          <label>
            <span style={{ display: 'block', marginBottom: '7px' }}>
              Product
            </span>
            <select
              style={inputStyle}
              value={product}
              onChange={handleProductChange}
              disabled={productsLoading || configuredProducts.length === 0}
            >
              {configuredProducts.map((item) => (
                <option key={item.name} value={item.name}>
                  {item.name}{item.displayVersion ? ` ${item.displayVersion}` : ''}
                </option>
              ))}
            </select>
          </label>

          <label>
            <span style={{ display: 'block', marginBottom: '7px' }}>
              Version
            </span>
            <input
              style={inputStyle}
              value={version}
              onChange={(e) => {
                setVersion(e.target.value)
                setResult(null)
              }}
              placeholder="Enter exact version, e.g. 16.3"
              disabled={productsLoading || !selectedProduct}
            />
          </label>
        </div>

        <p style={{ fontSize: '12px', color: 'var(--text-secondary, #6b7280)' }}>
          Product choices come from application.yaml. Enter the exact installed
          version to assess it. Configured range: {selectedProduct?.versionStart || 'not set'}
          {' '}to {selectedProduct?.versionEnd || 'not set'}.
        </p>

        <button
          className="primary-button"
          onClick={runAssessment}
          disabled={loading || productsLoading || !product || !version.trim()}
        >
          {productsLoading ? 'Loading products...' : loading ? 'Assessing...' : 'Assess Version'}
        </button>
      </section>

      {error && (
        <div className="error-banner">
          {error}
        </div>
      )}

      {result && (
        <>
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))',
              gap: '14px',
            }}
          >
            <div style={cardStyle}>
              <div style={{ color: '#b91c1c', fontSize: '13px' }}>
                Affected
              </div>
              <div style={{ fontSize: '28px', fontWeight: 700 }}>
                {result.affected}
              </div>
            </div>

            <div style={cardStyle}>
              <div style={{ color: '#15803d', fontSize: '13px' }}>
                Not affected
              </div>
              <div style={{ fontSize: '28px', fontWeight: 700 }}>
                {result.notAffected}
              </div>
            </div>

            <div style={cardStyle}>
              <div style={{ color: '#a16207', fontSize: '13px' }}>
                Unknown
              </div>
              <div style={{ fontSize: '28px', fontWeight: 700 }}>
                {result.unknown}
              </div>
            </div>
          </div>

          <section style={cardStyle}>
            <h3 style={{ marginTop: 0 }}>
              {result.product} — Version {result.version}
            </h3>

            <div
              style={{
                display: 'grid',
                gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))',
                gap: '12px',
                marginBottom: '18px',
              }}
            >
              <input
                style={inputStyle}
                placeholder="Search CVE or title..."
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />

              <select
                style={inputStyle}
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
              >
                <option value="ALL">All assessment results</option>
                <option value="AFFECTED">Affected</option>
                <option value="NOT_AFFECTED">Not affected</option>
                <option value="UNKNOWN">Unknown</option>
              </select>
            </div>

            <div style={{ overflowX: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                <thead>
                  <tr style={{ textAlign: 'left', borderBottom: '1px solid var(--border-color, #e5e7eb)' }}>
                    <th style={{ padding: '12px' }}>CVE ID</th>
                    <th style={{ padding: '12px' }}>Title</th>
                    <th style={{ padding: '12px' }}>Severity</th>
                    <th style={{ padding: '12px' }}>CVSS</th>
                    <th style={{ padding: '12px' }}>Assessment</th>
                    <th style={{ padding: '12px' }}>Reason</th>
                  </tr>
                </thead>

                <tbody>
                  {rows.map((row) => {
                    const item = row.vulnerability || {}
                    const colors = statusColors[row.status] || statusColors.UNKNOWN

                    return (
                      <tr
                        key={item.id || item.cveId}
                        style={{ borderBottom: '1px solid var(--border-color, #e5e7eb)' }}
                      >
                        <td style={{ padding: '12px', whiteSpace: 'nowrap' }}>
                          {item.cveId || 'N/A'}
                        </td>
                        <td style={{ padding: '12px', minWidth: '220px' }}>
                          {item.title || 'Untitled vulnerability'}
                        </td>
                        <td style={{ padding: '12px' }}>
                          {item.severity || 'UNKNOWN'}
                        </td>
                        <td style={{ padding: '12px' }}>
                          {item.cvssScore ?? 'N/A'}
                        </td>
                        <td style={{ padding: '12px' }}>
                          <span
                            style={{
                              background: colors.background,
                              color: colors.color,
                              padding: '5px 9px',
                              borderRadius: '20px',
                              fontSize: '12px',
                              fontWeight: 600,
                              whiteSpace: 'nowrap',
                            }}
                          >
                            {row.status}
                          </span>
                        </td>
                        <td style={{ padding: '12px', minWidth: '220px' }}>
                          {row.reason}
                        </td>
                      </tr>
                    )
                  })}

                  {rows.length === 0 && (
                    <tr>
                      <td colSpan="6" style={{ padding: '20px', textAlign: 'center' }}>
                        No matching vulnerabilities found.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            <p style={{ color: 'var(--text-secondary, #6b7280)', fontSize: '12px' }}>
              Showing {rows.length} of {result.results?.length || 0} records.
              Unknown means the available NVD configuration was insufficient
              for a reliable assessment.
            </p>
          </section>
        </>
      )}
    </div>
  )
}
