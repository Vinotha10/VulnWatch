import {
  ResponsiveContainer, BarChart, Bar, XAxis, YAxis,
  Tooltip, CartesianGrid
} from 'recharts'

export default function ProductChart({ vulnerabilities }) {
  const counts = {}

  vulnerabilities.forEach((item) => {
    counts[item.productName] = (counts[item.productName] || 0) + 1
  })

  const data = Object.entries(counts).map(([product, count]) => ({
    product,
    count,
  }))

  return (
    <div className="panel">
      <div className="panel-heading">
        <div>
          <h3>Product Exposure</h3>
          <p>Vulnerability count by monitored product</p>
        </div>
      </div>

      {data.length === 0 ? (
        <div className="empty-chart">No product data available</div>
      ) : (
        <div className="chart-container">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={data}>
              <CartesianGrid stroke="#25344b" strokeDasharray="3 3" />
              <XAxis dataKey="product" stroke="#94a3b8" fontSize={11} />
              <YAxis stroke="#94a3b8" allowDecimals={false} />
              <Tooltip
                contentStyle={{
                  background: '#17243a',
                  border: '1px solid #334155',
                  borderRadius: 8,
                  color: '#fff',
                }}
              />
              <Bar dataKey="count" fill="#38bdf8" radius={[5, 5, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </div>
  )
}
