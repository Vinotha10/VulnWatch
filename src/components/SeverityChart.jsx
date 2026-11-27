import {
  ResponsiveContainer, PieChart, Pie, Cell, Tooltip, Legend
} from 'recharts'

const COLORS = {
  CRITICAL: '#ef4444',
  HIGH: '#f97316',
  MEDIUM: '#eab308',
  LOW: '#22c55e',
  UNKNOWN: '#64748b',
}

export default function SeverityChart({ vulnerabilities }) {
  const levels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']

  const data = levels.map((level) => ({
    name: level,
    value: vulnerabilities.filter((v) => v.severity === level).length,
  })).filter((item) => item.value > 0)

  return (
    <div className="panel">
      <div className="panel-heading">
        <div>
          <h3>Severity Distribution</h3>
          <p>Vulnerabilities by severity level</p>
        </div>
      </div>

      {data.length === 0 ? (
        <div className="empty-chart">No vulnerability data available</div>
      ) : (
        <div className="chart-container">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={data}
                dataKey="value"
                nameKey="name"
                innerRadius={65}
                outerRadius={100}
                paddingAngle={4}
              >
                {data.map((entry) => (
                  <Cell key={entry.name} fill={COLORS[entry.name]} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{
                  background: '#17243a',
                  border: '1px solid #334155',
                  borderRadius: 8,
                  color: '#fff',
                }}
              />
              <Legend />
            </PieChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  )
}
