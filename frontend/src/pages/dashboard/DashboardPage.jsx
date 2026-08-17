import { useState, useCallback } from 'react'
import {
  AreaChart, Area, BarChart, Bar, PieChart, Pie, Cell,
  XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Legend,
} from 'recharts'
import {
  MdDashboard, MdRefresh, MdWarning, MdBugReport,
  MdSecurity, MdPublic, MdLock, MdFlashOn,
  MdPhishing, MdComputer, MdStorage, MdMemory,
} from 'react-icons/md'
import { format } from 'date-fns'
import { dashboardAPI, logsAPI } from '../../services/api'
import { usePolling } from '../../hooks/usePolling'
import StatCard from '../../components/common/StatCard'
import SeverityBadge from '../../components/common/SeverityBadge'
import PageHeader from '../../components/common/PageHeader'
import toast from 'react-hot-toast'

const PIE_COLORS = { critical: '#ef4444', high: '#f97316', medium: '#f59e0b', low: '#10b981', info: '#3b82f6' }

function CustomTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null
  return (
    <div className="bg-[#0f172a] border border-[#1e293b] rounded-xl p-3 shadow-2xl text-xs">
      <p className="text-[#94a3b8] mb-2 font-medium">{label}</p>
      {payload.map(p => (
        <div key={p.name} className="flex items-center gap-2">
          <span className="w-2 h-2 rounded-full" style={{ background: p.color }} />
          <span className="text-[#64748b] capitalize">{p.name}:</span>
          <span className="text-white font-mono">{p.value}</span>
        </div>
      ))}
    </div>
  )
}

export default function DashboardPage() {
  const [stats,        setStats]        = useState(null)
  const [health,       setHealth]       = useState(null)
  const [timeline,     setTimeline]     = useState([])
  const [topAttackers, setTopAttackers] = useState([])
  const [severityDist, setSeverityDist] = useState({})
  const [recentInc,    setRecentInc]    = useState([])
  const [loading,      setLoading]      = useState(true)
  const [simulating,   setSimulating]   = useState(false)

  const fetchAll = useCallback(async () => {
    try {
      const [s, h, tl, ta, sd, ri] = await Promise.all([
        dashboardAPI.stats(),
        dashboardAPI.health(),
        dashboardAPI.timeline(24),
        dashboardAPI.topAttackers(8),
        dashboardAPI.severityDist(),
        dashboardAPI.recentIncidents(5),
      ])
      setStats(s.data)
      setHealth(h.data)
      setTimeline(tl.data.map(t => ({
        ...t,
        time: t.time ? format(new Date(t.time), 'HH:mm') : '',
      })))
      setTopAttackers(ta.data)
      setSeverityDist(sd.data)
      setRecentInc(ri.data)
    } catch (e) {
      console.error(e)
    } finally {
      setLoading(false)
    }
  }, [])

  usePolling(fetchAll, 30000)

  const handleSimulate = async () => {
    setSimulating(true)
    try {
      const res = await logsAPI.simulate({ count: 200, hours_back: 24, run_analysis: true })
      toast.success(`Simulated ${res.data.logs_inserted} logs → ${res.data.alerts_generated} alerts`)
      setTimeout(fetchAll, 1000)
    } catch { toast.error('Simulation failed') }
    finally { setSimulating(false) }
  }

  const pieData = Object.entries(severityDist).map(([name, value]) => ({ name, value }))

  return (
    <div className="space-y-6">
      <PageHeader
        icon={MdDashboard}
        title="Security Operations Center"
        subtitle="Real-time threat monitoring and incident overview"
        actions={
          <div className="flex gap-2">
            <button onClick={fetchAll} className="btn-secondary">
              <MdRefresh size={16} /> Refresh
            </button>
            <button onClick={handleSimulate} disabled={simulating} className="btn-primary">
              <MdFlashOn size={16} />
              {simulating ? 'Simulating...' : 'Simulate Logs'}
            </button>
          </div>
        }
      />

      {/* ── KPI Grid ── */}
      <div className="grid grid-cols-2 md:grid-cols-4 xl:grid-cols-5 gap-4">
        <StatCard icon={MdStorage}  label="Total Logs Today" value={stats?.total_logs || 0}         color="blue"   trend={stats?.logs_trend} />
        <StatCard icon={MdWarning}  label="Critical Alerts"  value={stats?.critical_alerts || 0}    color="red"    trend={stats?.alerts_trend} />
        <StatCard icon={MdSecurity} label="High Alerts"      value={stats?.high_alerts || 0}        color="orange" />
        <StatCard icon={MdBugReport}label="Open Incidents"   value={stats?.open_incidents || 0}     color="yellow" />
        <StatCard icon={MdPublic}   label="Malicious IPs"    value={stats?.malicious_ips || 0}      color="red"    />
        <StatCard icon={MdLock}     label="Failed Logins"    value={stats?.failed_logins || 0}      color="orange" />
        <StatCard icon={MdFlashOn}  label="Brute Force"      value={stats?.brute_force_attempts||0} color="yellow" />
        <StatCard icon={MdPhishing} label="Phishing Attempts"value={stats?.phishing_attempts || 0}  color="purple" />
        <StatCard icon={MdWarning}  label="Malware Alerts"   value={stats?.malware_alerts || 0}     color="red"    />
        <StatCard icon={MdSecurity} label="Resolved Today"   value={stats?.resolved_incidents || 0} color="green"  />
      </div>

      {/* ── System Health ── */}
      <div className="grid grid-cols-3 gap-4">
        {[
          { label: 'CPU Usage',    value: health?.cpu_usage    || 0, color: health?.cpu_usage    > 80 ? 'red' : 'blue' },
          { label: 'Memory Usage', value: health?.memory_usage || 0, color: health?.memory_usage > 80 ? 'red' : 'green' },
          { label: 'Disk Usage',   value: health?.disk_usage   || 0, color: health?.disk_usage   > 85 ? 'red' : 'yellow' },
        ].map(({ label, value, color }) => (
          <div key={label} className="sw-card">
            <div className="flex justify-between items-center mb-3">
              <span className="text-xs font-semibold text-[#64748b] uppercase tracking-wider">{label}</span>
              <span className={`text-sm font-bold font-mono ${color === 'red' ? 'text-red-400' : color === 'green' ? 'text-emerald-400' : 'text-blue-400'}`}>
                {value.toFixed(1)}%
              </span>
            </div>
            <div className="progress-bar">
              <div
                className={`progress-fill ${color === 'red' ? 'bg-red-500' : color === 'green' ? 'bg-emerald-500' : 'bg-blue-500'}`}
                style={{ width: `${Math.min(value, 100)}%` }}
              />
            </div>
          </div>
        ))}
      </div>

      {/* ── Charts Row 1 ── */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Alert Timeline */}
        <div className="xl:col-span-2 sw-card">
          <div className="flex items-center justify-between mb-5">
            <div>
              <h3 className="text-sm font-semibold text-white">Alert Timeline</h3>
              <p className="text-xs text-[#64748b] mt-0.5">Hourly alert distribution (last 24h)</p>
            </div>
            <div className="flex gap-3 text-xs text-[#64748b]">
              {['critical','high','medium','low'].map(s => (
                <span key={s} className="flex items-center gap-1">
                  <span className="w-2 h-2 rounded-full" style={{ background: PIE_COLORS[s] }} />
                  {s}
                </span>
              ))}
            </div>
          </div>
          <ResponsiveContainer width="100%" height={220}>
            <AreaChart data={timeline}>
              <defs>
                {['critical','high','medium','low'].map(s => (
                  <linearGradient key={s} id={`grad-${s}`} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%"  stopColor={PIE_COLORS[s]} stopOpacity={0.3} />
                    <stop offset="95%" stopColor={PIE_COLORS[s]} stopOpacity={0} />
                  </linearGradient>
                ))}
              </defs>
              <CartesianGrid strokeDasharray="3 3" />
              <XAxis dataKey="time" tick={{ fontSize: 10, fill: '#64748b' }} />
              <YAxis tick={{ fontSize: 10, fill: '#64748b' }} width={30} />
              <Tooltip content={<CustomTooltip />} />
              {['critical','high','medium','low'].map(s => (
                <Area key={s} type="monotone" dataKey={s} stackId="1"
                  stroke={PIE_COLORS[s]} fill={`url(#grad-${s})`} strokeWidth={1.5} />
              ))}
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {/* Severity Distribution */}
        <div className="sw-card">
          <h3 className="text-sm font-semibold text-white mb-1">Severity Distribution</h3>
          <p className="text-xs text-[#64748b] mb-5">All-time alert breakdown</p>
          <ResponsiveContainer width="100%" height={180}>
            <PieChart>
              <Pie data={pieData} cx="50%" cy="50%" innerRadius={50} outerRadius={80}
                dataKey="value" paddingAngle={3}>
                {pieData.map(entry => (
                  <Cell key={entry.name} fill={PIE_COLORS[entry.name] || '#64748b'} />
                ))}
              </Pie>
              <Tooltip formatter={(v, n) => [v, n]} contentStyle={{ background:'#0f172a', border:'1px solid #1e293b', borderRadius:8 }} />
            </PieChart>
          </ResponsiveContainer>
          <div className="space-y-2 mt-2">
            {pieData.map(d => (
              <div key={d.name} className="flex items-center justify-between text-xs">
                <span className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-full" style={{ background: PIE_COLORS[d.name] || '#64748b' }} />
                  <span className="text-[#94a3b8] capitalize">{d.name}</span>
                </span>
                <span className="text-white font-mono font-semibold">{d.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* ── Charts Row 2 ── */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-6">
        {/* Top Attackers */}
        <div className="sw-card">
          <h3 className="text-sm font-semibold text-white mb-1">Top Threat Sources</h3>
          <p className="text-xs text-[#64748b] mb-5">Most active malicious IPs</p>
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={topAttackers} layout="vertical">
              <CartesianGrid strokeDasharray="3 3" horizontal={false} />
              <XAxis type="number" tick={{ fontSize: 10, fill: '#64748b' }} />
              <YAxis type="category" dataKey="ip" tick={{ fontSize: 10, fill: '#94a3b8' }} width={120} />
              <Tooltip content={<CustomTooltip />} />
              <Bar dataKey="count" fill="#ef4444" radius={[0, 4, 4, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* Recent Incidents */}
        <div className="sw-card">
          <h3 className="text-sm font-semibold text-white mb-1">Recent Incidents</h3>
          <p className="text-xs text-[#64748b] mb-4">Latest security incidents</p>
          <div className="space-y-3">
            {recentInc.length === 0 && (
              <div className="text-center py-8 text-[#475569] text-sm">
                No incidents yet — <span className="text-blue-400 cursor-pointer" onClick={handleSimulate}>generate demo data</span>
              </div>
            )}
            {recentInc.map((inc) => (
              <div key={inc._id} className="flex items-start gap-3 p-3 bg-[#0a0f1e] rounded-xl border border-[#1e293b] hover:border-[#334155] transition-colors">
                <div className={`w-2 h-2 mt-1.5 rounded-full shrink-0 ${
                  inc.severity === 'critical' ? 'bg-red-500 animate-pulse' :
                  inc.severity === 'high'     ? 'bg-orange-500' :
                  inc.severity === 'medium'   ? 'bg-yellow-500' : 'bg-emerald-500'
                }`} />
                <div className="flex-1 min-w-0">
                  <p className="text-sm font-medium text-white truncate">{inc.title}</p>
                  <p className="text-xs text-[#64748b] mt-0.5">{inc.incident_id} · {inc.status}</p>
                </div>
                <SeverityBadge severity={inc.severity} />
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  )
}
