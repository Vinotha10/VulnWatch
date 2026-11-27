import { RefreshCw, Radio, Clock3 } from 'lucide-react'
import { formatDateTime } from '../utils/formatters'

export default function Header({
  page,
  live,
  lastUpdated,
  onRefresh,
  syncing,
}) {
  const titles = {
    overview: ['Security Overview', 'Monitor vulnerabilities across your products'],
    vulnerabilities: ['Vulnerability Explorer', 'Search and investigate security findings'],
  }

  const [title, subtitle] = titles[page] || titles.overview

  return (
    <header className="top-header">
      <div>
        <h2>{title}</h2>
        <p>{subtitle}</p>
      </div>

      <div className="header-actions">
        <div className={`connection ${live ? 'connected' : ''}`}>
          <Radio size={15} />
          {live ? 'Live connected' : 'Connecting'}
        </div>

        <div className="last-updated">
          <Clock3 size={14} />
          {lastUpdated ? formatDateTime(lastUpdated) : 'Not updated'}
        </div>

        <button
          className="refresh-button"
          onClick={onRefresh}
          disabled={syncing}
          title="Refresh data"
        >
          <RefreshCw size={16} className={syncing ? 'spin' : ''} />
          Refresh
        </button>
      </div>
    </header>
  )
}
