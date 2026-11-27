import { useEffect, useState, useCallback } from 'react'
import {
  FolderSearch,
  RefreshCw,
  ShieldCheck,
  GitBranch,
  Lock,
  Globe,
  Clock,
  CheckCircle2,
  AlertCircle,
  FolderGit2
} from 'lucide-react'

import api from '../api/vulnApi'
import MonitoringRegistration from './MonitoringRegistration'
import './GitHubMonitoring.css'

export default function GitHubMonitoring() {
  const [repositories, setRepositories] = useState([])
  const [monitored, setMonitored] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [message, setMessage] = useState('')

  const loadRepositories = useCallback(async () => {
    setLoading(true)
    setError('')

    try {
      const [availableResponse, monitoredResponse] =
        await Promise.all([
          api.get('/github-app/repositories'),
          api.get('/github-app/monitoring/repositories')
        ])

      setRepositories(
        Array.isArray(availableResponse.data)
          ? availableResponse.data
          : []
      )

      setMonitored(
        Array.isArray(monitoredResponse.data)
          ? monitoredResponse.data
          : []
      )
    } catch (err) {
      setError(
        err.response?.data?.message ||
        err.response?.data?.error ||
        err.message ||
        'Unable to load GitHub repositories.'
      )
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    loadRepositories()
  }, [loadRepositories])

  
  const monitoredIds = new Set(
    monitored.map(repo => String(repo.githubRepositoryId))
  )

  const formatDate = (value) => {
    if (!value) return 'Not scanned yet'

    const date = new Date(value)

    if (Number.isNaN(date.getTime())) return 'Not available'
    return date.toLocaleString()
  }

  return (
    <div className="github-monitoring">

      <div className="github-page-heading">
        <div>
          <div className="eyebrow">GITHUB SECURITY</div>
          <h1>GitHub Repository Monitoring</h1>
          <p>
            Monitor Maven dependencies and security vulnerabilities
            across your GitHub repositories.
          </p>
        </div>

        <button
          className="github-refresh-button"
          onClick={loadRepositories}
          disabled={loading}
        >
          <RefreshCw
            size={16}
            className={loading ? 'github-spin' : ''}
          />
          Refresh
        </button>
      </div>

      {error && (
        <div className="github-alert github-alert-error">
          <AlertCircle size={18} />
          <span>{error}</span>
        </div>
      )}

      {message && (
        <div className="github-alert github-alert-success">
          <CheckCircle2 size={18} />
          <span>{message}</span>
        </div>
      )}

      <div className="github-status-card">
        <div className="github-status-icon">
          <FolderSearch size={27} />
        </div>

        <div className="github-status-content">
          <h3>GitHub App Integration</h3>
          <p>
            VulnWatch Monitor · Repository access
          </p>
        </div>

        <div className="github-connected">
          <span />
          {loading ? 'Checking connection...' : error ? 'Connection error' : 'Connected'}
        </div>
      </div>

      <div className="github-stats-grid">
        <div className="github-stat-card">
          <div className="github-stat-icon">
            <FolderGit2 size={20} />
          </div>
          <div>
            <span>Available Repositories</span>
            <strong>{repositories.length}</strong>
          </div>
        </div>

        <div className="github-stat-card">
          <div className="github-stat-icon">
            <ShieldCheck size={20} />
          </div>
          <div>
            <span>Registered Repositories</span>
            <strong>{monitored.length}</strong>
          </div>
        </div>

        <div className="github-stat-card">
          <div className="github-stat-icon">
            <CheckCircle2 size={20} />
          </div>
          <div>
            <span>Monitoring Enabled</span>
            <strong>
              {monitored.filter(repo => repo.monitoringEnabled).length}
            </strong>
          </div>
        </div>
      </div>

      <div className="github-section-heading">
        <div>
          <h2>Installed Repositories</h2>
          <p>
            Repositories accessible through your GitHub App installation.
          </p>
        </div>
      </div>

      <MonitoringRegistration onRegistered={loadRepositories} />

      {loading ? (
        <div className="github-empty-state">
          <RefreshCw size={25} className="github-spin" />
          <p>Loading repositories...</p>
        </div>
      ) : repositories.length === 0 ? (
        <div className="github-empty-state">
          <FolderGit2 size={32} />
          <h3>No repositories found</h3>
          <p>
            Check that your GitHub App is installed and has repository access.
          </p>
        </div>
      ) : (
        <div className="github-repository-grid">
          {repositories.map(repo => {
            const isMonitored = monitoredIds.has(
              String(repo.id)
            )

            return (
              <div
                className="github-repository-card"
                key={repo.id}
              >
                <div className="github-repo-top">
                  <div className="github-repo-icon">
                    <FolderSearch size={22} />
                  </div>

                  <span className={
                    isMonitored
                      ? 'github-repo-badge enabled'
                      : 'github-repo-badge pending'
                  }>
                    {isMonitored ? 'Registered' : 'Not registered'}
                  </span>
                </div>

                <h3>{repo.full_name || repo.name}</h3>

                <div className="github-repo-details">
                  <span>
                    <GitBranch size={15} />
                    {repo.default_branch || 'Default branch unavailable'}
                  </span>

                  <span>
                    {repo.private ? (
                      <Lock size={15} />
                    ) : (
                      <Globe size={15} />
                    )}
                    {repo.private ? 'Private' : 'Public'}
                  </span>
                </div>

                <div className="github-repo-footer">
                  <span>
                    {isMonitored
                      ? 'Monitoring registered'
                      : 'Registration required'}
                  </span>

                  <a
                    href={repo.html_url}
                    target="_blank"
                    rel="noreferrer"
                  >
                    View repository
                  </a>
                </div>
              </div>
            )
          })}
        </div>
      )}

      <div className="github-section-heading github-registered-heading">
        <div>
          <h2>Monitoring Overview</h2>
          <p>Repositories registered in VulnWatch.</p>
        </div>
      </div>

      <div className="github-table-wrapper">
        <table className="github-table">
          <thead>
            <tr>
              <th>Repository</th>
              <th>Branch</th>
              <th>Status</th>
              <th>Last Scan</th>
              <th>Next Scan</th>
            </tr>
          </thead>

          <tbody>
            {monitored.map(repo => (
              <tr key={repo.id}>
                <td>
                  <strong>{repo.fullName}</strong>
                </td>

                <td>{repo.defaultBranch || '-'}</td>

                <td>
                  <span className={
                    repo.monitoringEnabled
                      ? 'github-repo-badge enabled'
                      : 'github-repo-badge pending'
                  }>
                    {repo.monitoringEnabled ? 'Enabled' : 'Disabled'}
                  </span>
                </td>

                <td>
                  <span className="github-date">
                    <Clock size={14} />
                    {formatDate(repo.lastScanAt)}
                  </span>
                </td>

                <td>{formatDate(repo.nextScanAt)}</td>
              </tr>
            ))}

            {monitored.length === 0 && (
              <tr>
                <td colSpan="5" className="github-table-empty">
                  No repositories registered yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

    </div>
  )
}