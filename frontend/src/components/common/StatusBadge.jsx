import clsx from 'clsx'

const MAP = {
  open:           'badge-open',
  investigating:  'badge-investigating',
  resolved:       'badge-resolved',
  closed:         'badge-closed',
  false_positive: 'badge-false_positive',
  escalated:      'badge-escalated',
  in_progress:    'badge-investigating',
  contained:      'badge-resolved',
  eradicated:     'badge-resolved',
}

export default function StatusBadge({ status }) {
  const s = (status || '').toLowerCase()
  const label = s.replace('_', ' ').replace(/\b\w/g, l => l.toUpperCase())
  return (
    <span className={clsx(MAP[s] || 'badge-info')}>
      {label}
    </span>
  )
}
