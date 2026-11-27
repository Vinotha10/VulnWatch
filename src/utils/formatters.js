export function formatDate(value) {
  if (!value) return 'Not available'

  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return 'Not available'

  return date.toLocaleDateString('en-IN', {
    day: '2-digit',
    month: 'short',
    year: 'numeric',
  })
}

export function formatDateTime(value) {
  if (!value) return 'Not available'

  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return 'Not available'

  return date.toLocaleString('en-IN')
}

export function severityColor(severity) {
  const colors = {
    CRITICAL: 'text-red-400 bg-red-400/10 border-red-400/30',
    HIGH: 'text-orange-400 bg-orange-400/10 border-orange-400/30',
    MEDIUM: 'text-yellow-400 bg-yellow-400/10 border-yellow-400/30',
    LOW: 'text-green-400 bg-green-400/10 border-green-400/30',
  }

  return colors[severity] || 'text-slate-400 bg-slate-400/10 border-slate-400/30'
}

export function shortText(value, length = 100) {
  if (!value) return 'No description available'
  return value.length > length
    ? `${value.slice(0, length)}...`
    : value
}
