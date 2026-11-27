import axios from 'axios'

const api = axios.create({
  baseURL: '/api',
  timeout: 20000,
  headers: { 'Content-Type': 'application/json' },
})

export function normalizeVulnerability(item) {
  return {
    ...item,
    cveId: item.cveId || item.cve_id || item.id,
    vulnerabilityName:
      item.vulnerabilityName ||
      item.vulnerability_name ||
      "Unclassified",
    productName:
      item.product?.name ||
      item.productName ||
      item.product_name ||
      item.product ||
      "Unknown",
    cweId: item.cweId || item.cwe_id || null,
    cvssScore: item.cvssScore ?? item.cvss_score ?? null,
    severity: item.severity || "UNKNOWN",
    publishedAt: item.publishedAt || item.published_at,
    source: item.source || "UNKNOWN",
    kev: item.kev ?? false,
  };
}

function unwrapList(response) {
  const data = response.data
  if (Array.isArray(data)) return data
  if (Array.isArray(data?.content)) return data.content
  if (Array.isArray(data?.data)) return data.data
  if (Array.isArray(data?.items)) return data.items
  return []
}

export const vulnApi = {
  async getHealth() {
    const response = await api.get('/health')
    return response.data
  },

async getVulnerabilities() {
  const pageSize = 100

  const firstResponse = await api.get('/vulns', {
    params: {
      page: 0,
      size: pageSize,
    },
  })

  const firstItems = unwrapList(firstResponse)
  const pageData = firstResponse.data

  const totalElements = Number(
    pageData?.totalElements ??
    pageData?.total_elements ??
    firstItems.length
  )

  const totalPages = Number(
    pageData?.totalPages ??
    pageData?.total_pages ??
    Math.ceil(totalElements / pageSize)
  )

  const remainingResponses = await Promise.all(
    Array.from(
      { length: Math.max(0, totalPages - 1) },
      (_, index) =>
        api.get('/vulns', {
          params: {
            page: index + 1,
            size: pageSize,
          },
        })
    )
  )

  const allItems = [
    ...firstItems,
    ...remainingResponses.flatMap(unwrapList),
  ]

  return allItems.map(normalizeVulnerability)
},

  async getVulnerability(id) {
    const response = await api.get(`/vulns/${id}`)
    return normalizeVulnerability(response.data)
  },

  async getProducts() {
    const response = await api.get('/products')
    return unwrapList(response).map((item) =>
      typeof item === 'string' ? item : item.name
    ).filter(Boolean)
  },

  async assessVersion(product, version) {
  const response = await api.get('/vulns/version-assessment', {
    params: {
      product,
      version,
    },
  })

  return response.data
},
  async runSync() {
    const response = await api.post('/sync/run')
    return response.data
  },

  async getGitHubRepositories() {
    const response = await api.get('/github-app/repositories')
    return response.data
  },

  async registerGitHubRepositories() {
    const response = await api.post(
      '/github-app/monitoring/register'
    )
    return response.data
  },

  async getMonitoredRepositories() {
    const response = await api.get(
      '/github-app/monitoring/repositories'
    )
    return response.data
  },

  createStream(onUpdate, onStatus) {
    const source = new EventSource('/api/stream')

    const handleUpdate = (event) => {
      onUpdate?.(event)
    }

    source.addEventListener('new-vuln', handleUpdate)
    source.addEventListener('vuln-updated', handleUpdate)
    source.addEventListener('ping', handleUpdate)

    source.onopen = () => onStatus?.(true)
    source.onerror = () => onStatus?.(false)

    return () => {
      source.close()
    }
  },
}

export default api