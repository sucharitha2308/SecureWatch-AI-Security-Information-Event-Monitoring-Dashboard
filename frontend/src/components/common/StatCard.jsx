import CountUp from 'react-countup'
import clsx from 'clsx'

const COLOR_MAP = {
  red:    { bg: 'bg-red-500/10',     border: 'border-red-500/20',     text: 'text-red-400',     icon: 'bg-red-500/20' },
  orange: { bg: 'bg-orange-500/10',  border: 'border-orange-500/20',  text: 'text-orange-400',  icon: 'bg-orange-500/20' },
  yellow: { bg: 'bg-yellow-500/10',  border: 'border-yellow-500/20',  text: 'text-yellow-400',  icon: 'bg-yellow-500/20' },
  green:  { bg: 'bg-emerald-500/10', border: 'border-emerald-500/20', text: 'text-emerald-400', icon: 'bg-emerald-500/20' },
  blue:   { bg: 'bg-blue-500/10',    border: 'border-blue-500/20',    text: 'text-blue-400',    icon: 'bg-blue-500/20' },
  purple: { bg: 'bg-purple-500/10',  border: 'border-purple-500/20',  text: 'text-purple-400',  icon: 'bg-purple-500/20' },
  cyan:   { bg: 'bg-cyan-500/10',    border: 'border-cyan-500/20',    text: 'text-cyan-400',    icon: 'bg-cyan-500/20' },
  gray:   { bg: 'bg-slate-500/10',   border: 'border-slate-500/20',   text: 'text-slate-400',   icon: 'bg-slate-500/20' },
}

export default function StatCard({ icon: Icon, label, value, color = 'blue', trend, suffix = '' }) {
  const c = COLOR_MAP[color] || COLOR_MAP.blue

  return (
    <div className={clsx('relative overflow-hidden rounded-xl border p-5 transition-all duration-200 hover:scale-[1.02] cursor-default', c.bg, c.border)}>
      {/* Background glow */}
      <div className={clsx('absolute top-0 right-0 w-24 h-24 rounded-full opacity-10 blur-2xl', `bg-${color}-500`)} />

      <div className="flex items-start justify-between relative z-10">
        <div>
          <p className="text-xs font-medium text-[#64748b] uppercase tracking-wider mb-2">{label}</p>
          <p className={clsx('text-2xl font-bold font-mono', c.text)}>
            <CountUp end={typeof value === 'number' ? value : 0} duration={1.5} separator="," preserveValue />
            {suffix}
          </p>
          {trend !== undefined && (
            <p className={clsx('text-xs mt-1.5', trend >= 0 ? 'text-red-400' : 'text-emerald-400')}>
              {trend >= 0 ? '↑' : '↓'} {Math.abs(trend)}% vs yesterday
            </p>
          )}
        </div>
        <div className={clsx('w-10 h-10 rounded-xl flex items-center justify-center', c.icon)}>
          <Icon className={clsx('text-xl', c.text)} />
        </div>
      </div>
    </div>
  )
}
