import clsx from 'clsx'

const MAP = {
  critical: 'badge-critical',
  high:     'badge-high',
  medium:   'badge-medium',
  low:      'badge-low',
  info:     'badge-info',
}

export default function SeverityBadge({ severity }) {
  const s = (severity || '').toLowerCase()
  return (
    <span className={clsx(MAP[s] || 'badge-info')}>
      <span className="w-1.5 h-1.5 rounded-full bg-current" />
      {severity?.toUpperCase() || 'UNKNOWN'}
    </span>
  )
}
