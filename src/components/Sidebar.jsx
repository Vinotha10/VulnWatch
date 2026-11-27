import {
  ShieldCheck,
  LayoutDashboard,
  Bug,
  Activity,
  Database,
  FolderSearch,
} from 'lucide-react'

const menu = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'vulnerabilities', label: 'Vulnerabilities', icon: Bug },
  { id: 'project-scanner', label: 'Project Scanner', icon: FolderSearch },
  { id: 'github-monitoring', label: 'GitHub Monitoring', icon: FolderSearch },
]

export default function Sidebar({ page, setPage }) {
  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-icon">
          <ShieldCheck size={25} />
        </div>

        <div>
          <h1>VulnWatch</h1>
          <p>SECURITY INTELLIGENCE</p>
        </div>
      </div>

      <div className="nav-label">WORKSPACE</div>

      <nav className="nav-list">
        {menu.map(({ id, label, icon: Icon }) => (
          <button
            key={id}
            onClick={() => setPage(id)}
            className={`nav-item ${page === id ? 'active' : ''}`}
          >
            <Icon size={18} />
            <span>{label}</span>
          </button>
        ))}
      </nav>

      <div className="sidebar-bottom">
        <div className="source-box">
          <div className="source-heading">
            <Database size={15} /> DATA SOURCES
          </div>

          <p><span className="source-dot" /> NVD / NIST</p>
          <p><span className="source-dot" /> OSV.dev</p>
          <p><span className="source-dot" /> CISA KEV</p>
          <p><span className="source-dot" /> Official advisories</p>
        </div>

        <div className="sidebar-footer">
          <Activity size={14} /> VulnWatch v1.0
        </div>
      </div>
    </aside>
  )
}
