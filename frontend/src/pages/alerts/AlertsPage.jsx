import { useState, useCallback } from 'react'
import { useNavigate } from 'react-router-dom'
import { MdNotifications, MdRefresh, MdFilterList, MdOpenInNew, MdWarning } from 'react-icons/md'
import { format } from 'date-fns'
import { alertsAPI } from '../../services/api'
import { usePolling } from '../../hooks/usePolling'
import SeverityBadge from '../../components/common/SeverityBadge'
import StatusBadge from '../../components/common/StatusBadge'
import PageHeader from '../../components/common/PageHeader'
import toast from 'react-hot-toast'

const SEVERITIES   = ['','critical','high','medium','low']
const STATUSES     = ['','open','investigating','resolved','closed','false_positive','escalated']
const ALERT_TYPES  = ['','brute_force','malware','phishing','port_scan','data_exfiltration','impossible_travel','privilege_escalation','suspicious_ip','suspicious_powershell','anomaly']

const SEVERITY_BORDER = { critical:'border-l-red-500', high:'border-l-orange-500', medium:'border-l-yellow-500', low:'border-l-emerald-500', info:'border-l-blue-500' }

export default function AlertsPage() {
  const navigate = useNavigate()
  const [alerts,  setAlerts]  = useState([])
  const [stats,   setStats]   = useState({})
  const [total,   setTotal]   = useState(0)
  const [page,    setPage]    = useState(1)
  const [loading, setLoading] = useState(true)
  const [filters, setFilters] = useState({ severity:'', status:'', alert_type:'' })
  const [selected, setSelected] = useState(new Set())

  const PAGE_SIZE = 20

  const fetchAlerts = useCallback(async () => {
    try {
      const params = { page, page_size: PAGE_SIZE }
      if (filters.severity)   params.severity   = filters.severity
      if (filters.status)     params.status      = filters.status
      if (filters.alert_type) params.alert_type  = filters.alert_type
      const [alertRes, statsRes] = await Promise.all([
        alertsAPI.list(params),
        alertsAPI.stats(),
      ])
      setAlerts(alertRes.data.items)
      setTotal(alertRes.data.total)
      setStats(statsRes.data)
    } catch { /* handled globally */ }
    finally { setLoading(false) }
  }, [page, filters])

  usePolling(fetchAlerts, 15000)

  const handleAction = async (alertId, action, note = '') => {
    try {
      await alertsAPI.update(alertId, { status: action, note })
      toast.success(`Alert ${action}`)
      fetchAlerts()
    } catch { toast.error('Action failed') }
  }

  const toggleSelect = (id) => {
    setSelected(s => { const n = new Set(s); n.has(id) ? n.delete(id) : n.add(id); return n })
  }

  const totalPages = Math.ceil(total / PAGE_SIZE)

  return (
    <div className="space-y-6">
      <PageHeader
        icon={MdNotifications}
        title="Alert Management"
        subtitle={`${total.toLocaleString()} alerts · ${stats.critical||0} critical`}
        actions={
          <button onClick={fetchAlerts} className="btn-secondary"><MdRefresh size={16}/></button>
        }
      />

      {/* Stats row */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        {[
          { label:'Critical', count: stats.by_severity?.critical||0, color:'text-red-400',    bg:'bg-red-500/10',    border:'border-red-500/20' },
          { label:'High',     count: stats.by_severity?.high||0,     color:'text-orange-400', bg:'bg-orange-500/10', border:'border-orange-500/20' },
          { label:'Medium',   count: stats.by_severity?.medium||0,   color:'text-yellow-400', bg:'bg-yellow-500/10', border:'border-yellow-500/20' },
          { label:'Low',      count: stats.by_severity?.low||0,      color:'text-emerald-400',bg:'bg-emerald-500/10',border:'border-emerald-500/20' },
        ].map(({ label, count, color, bg, border }) => (
          <button key={label}
            onClick={() => { setFilters(f=>({...f,severity:label.toLowerCase()})); setPage(1) }}
            className={`${bg} border ${border} rounded-xl p-4 text-left hover:scale-[1.02] transition-transform`}
          >
            <p className={`text-2xl font-bold font-mono ${color}`}>{count}</p>
            <p className="text-xs text-[#64748b] mt-1">{label} Alerts</p>
          </button>
        ))}
      </div>

      {/* Filters */}
      <div className="sw-card flex flex-wrap gap-3 items-center">
        <MdFilterList className="text-[#64748b]" size={18} />
        {[
          { key:'severity',   opts:SEVERITIES,  label:'All Severities' },
          { key:'status',     opts:STATUSES,    label:'All Statuses' },
          { key:'alert_type', opts:ALERT_TYPES, label:'All Types' },
        ].map(({ key, opts, label }) => (
          <select key={key} value={filters[key]}
            onChange={e => { setFilters(f=>({...f,[key]:e.target.value})); setPage(1) }}
            className="sw-select w-auto text-xs"
          >
            <option value="">{label}</option>
            {opts.filter(Boolean).map(o=><option key={o} value={o}>{o.replace(/_/g,' ')}</option>)}
          </select>
        ))}
        {Object.values(filters).some(Boolean) && (
          <button onClick={()=>{setFilters({severity:'',status:'',alert_type:''});setPage(1)}}
            className="text-xs text-red-400 hover:text-red-300">Clear</button>
        )}
      </div>

      {/* Alert cards */}
      <div className="space-y-2">
        {loading ? Array.from({length:8}).map((_,i)=>(
          <div key={i} className="h-20 bg-[#0f172a] rounded-xl border border-[#1e293b] animate-pulse" />
        )) : alerts.length===0 ? (
          <div className="sw-card text-center py-20 text-[#475569]">
            <MdWarning size={40} className="mx-auto mb-3 text-[#334155]" />
            <p>No alerts found. Generate simulated logs from the Dashboard first.</p>
          </div>
        ) : alerts.map(alert => (
          <div key={alert._id}
            className={`sw-card border-l-4 ${SEVERITY_BORDER[alert.severity]||'border-l-slate-500'} 
              hover:bg-[#1e293b]/30 transition-colors cursor-pointer`}
            onClick={() => navigate(`/alerts/${alert.alert_id || alert._id}`)}
          >
            <div className="flex items-start gap-4">
              <input type="checkbox" className="mt-1 accent-blue-500 shrink-0"
                checked={selected.has(alert._id)}
                onClick={e=>e.stopPropagation()}
                onChange={()=>toggleSelect(alert._id)}
              />
              <div className="flex-1 min-w-0">
                <div className="flex items-start justify-between gap-3">
                  <div className="flex items-center gap-2 flex-wrap">
                    <SeverityBadge severity={alert.severity} />
                    <StatusBadge   status={alert.status} />
                    <span className="text-xs text-[#64748b] bg-[#1e293b] px-2 py-0.5 rounded font-mono">
                      {alert.alert_type?.replace(/_/g,' ')}
                    </span>
                  </div>
                  <span className="text-xs text-[#475569] font-mono shrink-0">
                    {alert.timestamp ? format(new Date(alert.timestamp),'MM/dd HH:mm') : '—'}
                  </span>
                </div>
                <p className="text-sm font-semibold text-white mt-2 truncate">{alert.title}</p>
                <p className="text-xs text-[#64748b] mt-1 truncate">{alert.description}</p>
                <div className="flex items-center gap-4 mt-2 text-xs text-[#475569]">
                  {alert.source_ip    && <span>🌐 {alert.source_ip}</span>}
                  {alert.hostname     && <span>💻 {alert.hostname}</span>}
                  {alert.username     && <span>👤 {alert.username}</span>}
                  {alert.mitre?.technique_id && (
                    <span className="text-cyan-500">{alert.mitre.technique_id} · {alert.mitre.tactic}</span>
                  )}
                  <span className="ml-auto font-semibold text-[#64748b]">
                    Risk: <span className={alert.risk_score>80?'text-red-400':alert.risk_score>50?'text-yellow-400':'text-emerald-400'}>
                      {alert.risk_score?.toFixed(0)||'—'}
                    </span>
                  </span>
                </div>
              </div>

              {/* Quick actions */}
              <div className="flex flex-col gap-1.5 shrink-0" onClick={e=>e.stopPropagation()}>
                {alert.status === 'open' && (
                  <button onClick={()=>handleAction(alert.alert_id||alert._id,'investigating')}
                    className="text-xs px-2.5 py-1 bg-yellow-500/10 border border-yellow-500/30 text-yellow-400 rounded hover:bg-yellow-500/20">
                    Investigate
                  </button>
                )}
                {['open','investigating'].includes(alert.status) && (
                  <button onClick={()=>handleAction(alert.alert_id||alert._id,'resolved','Quick resolved')}
                    className="text-xs px-2.5 py-1 bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 rounded hover:bg-emerald-500/20">
                    Resolve
                  </button>
                )}
                <button onClick={()=>navigate(`/alerts/${alert.alert_id||alert._id}`)}
                  className="text-xs px-2.5 py-1 bg-blue-500/10 border border-blue-500/30 text-blue-400 rounded hover:bg-blue-500/20 flex items-center gap-1">
                  <MdOpenInNew size={12}/> Details
                </button>
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Pagination */}
      {totalPages > 1 && (
        <div className="flex items-center justify-between">
          <span className="text-xs text-[#64748b]">Page {page} of {totalPages} · {total} alerts</span>
          <div className="flex gap-1">
            <button disabled={page<=1} onClick={()=>setPage(p=>p-1)}
              className="px-3 py-1.5 text-xs rounded-lg bg-[#1e293b] text-[#94a3b8] disabled:opacity-40 hover:bg-[#334155]">← Prev</button>
            <button disabled={page>=totalPages} onClick={()=>setPage(p=>p+1)}
              className="px-3 py-1.5 text-xs rounded-lg bg-[#1e293b] text-[#94a3b8] disabled:opacity-40 hover:bg-[#334155]">Next →</button>
          </div>
        </div>
      )}
    </div>
  )
}
