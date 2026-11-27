import { useCallback, useEffect, useState } from 'react'
import { vulnApi } from '../api/vulnApi'

export function useVulnData() {
  const [vulnerabilities, setVulnerabilities] = useState([])
  const [products, setProducts] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [live, setLive] = useState(false)
  const [lastUpdated, setLastUpdated] = useState(null)
  const [syncing, setSyncing] = useState(false)

  const refresh = useCallback(async () => {
    try {
      setError('')

      const results = await Promise.allSettled([
        vulnApi.getVulnerabilities(),
        vulnApi.getProducts(),
      ])

      if (results[0].status === 'fulfilled') {
        setVulnerabilities(results[0].value)
      } else {
        throw results[0].reason
      }

      if (results[1].status === 'fulfilled') {
        setProducts(results[1].value)
      } else {
        throw results[1].reason
      }

      setLastUpdated(new Date())

    } catch (err) {
      setError(
        err.response?.data?.message ||
        err.message ||
        'Unable to connect to the backend'
      )
    } finally {
      setLoading(false)
    }
  }, [])

  const runSync = async () => {
    setSyncing(true)

    try {
      await vulnApi.runSync()
      await refresh()
    } catch (err) {
      setError(
        err.response?.data?.message ||
        err.message ||
        'Manual sync failed'
      )
    } finally {
      setSyncing(false)
    }
  }

  useEffect(() => {
    refresh()

    const closeStream = vulnApi.createStream(() => {
      refresh()
    }, setLive)

    return () => closeStream()
  }, [refresh])

  return {
    vulnerabilities,
    products,
    loading,
    error,
    live,
    lastUpdated,
    syncing,
    refresh,
    runSync,
  }
}
