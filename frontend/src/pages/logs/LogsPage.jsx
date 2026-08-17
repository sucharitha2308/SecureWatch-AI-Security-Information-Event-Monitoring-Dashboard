import { useState, useCallback } from 'react'
import { MdFolderOpen, MdRefresh, MdCloudUpload, MdFlashOn, MdFilterList, MdOpenInNew } from 'react-icons/md'
import { format } from 'date-fns'
import { logsAPI } from '../../services/api'
import { usePolling } from '../../hooks/usePolling'
import SeverityBadge from '../../components/common/SeverityBadge'
import PageHeader from '../../components/common/PageHeader'
import toast from 'react-hot-toast'

const SOURCES = ['','windows_event','linux_syslog','firewall','apache','nginx','csv','json','simulated','network','endpoint']
const SEVERITIES = ['','critical','high','medium','low','info']
const EVENT_TYPES = ['','authentication','brute_force','malware','port_scan','data_exfiltration','phishing','privilege_escalation','network_traffic','process_execution','system_event']

export default function LogsPage() {
  const [logs,       setLogs]       = useState([])
  const [total,      setTotal]      = useState(0)
  const [page,       setPage]       = useState(1)
  const [loading,    setLoading]    = useState(true)
  const [simulating, setSimulating] = useState(false)
  const [uploading,  setUploading]  = useState(false)
  const [selected,   setSelected]   = useState(null)
  const [filters,    setFilters]    = useState({ severity:'', event_type:'', source:'', is_malicious:'' })

  const PAGE_SIZE = 25

  const fetchLogs = useCallback(async () => {
    try {
      const params = { page, page_size: PAGE_SIZE }
      if (filters.severity)    params.severity    = filters.severity
      if (filters.event_type)  params.event_type  = filters.event_type
      if (filters.source)      params.source      = filters.source
      if (filters.is_malicious === 'true')  params.is_malicious = true
      if (filters.is_malicious === 'false') params.is_malicious = false
      const { data } = await logsAPI.list(params)
      setLogs(data.items)
      setTotal(data.total)
    } catch { /* handled globally */ }
    finally { setLoading(false) }
  }, [page, filters])

  usePolling(fetchLogs, 20000)

  const handleSimulate = async () => {
    setSimulating(true)
    try {
      const { data } = await logsAPI.simulate({ count: 500, hours_back: 48, run_analysis: true })
      toast.success(`Generated ${data.logs_inserted} logs · ${data.alerts_generated} alerts triggered`)
      setPage(1); fetchLogs()
    } catch { toast.error('Simulation failed') }
    finally { setSimulating(false) }
  }

  const handleUpload = async (e) => {
    const file = e.target.files?.[0]
    if (!file) return
    setUploading(true)
    try {
      const ext = file.name.split('.').pop().toLowerCase()
      const source = ext === 'json' ? 'json' : ext === 'csv' ? 'csv' : 'simulated'
      const { data } = await logsAPI.upload(file, source)
      toast.success(`Uploaded ${data.logs_inserted} log entries`)
      fetchLogs()
    } catch { toast.error('Upload failed') }
    finally { setUploading(false); e.target.value = '' }
  }

  const totalPages = Math.ceil(total / PAGE_SIZE)

  return (
    <div className="space-y-6">
      <PageHeader
        icon={MdFolderOpen}
        title="Log Collection"
        subtitle={`${total.toLocaleString()} total log entries`}
        actions={
          <div className="flex gap-2">
            <label className="btn-secondary cursor-pointer">
              <MdCloudUpload size={16} />
              {uploading ? 'Uploading…' : 'Upload Logs'}
              <input type="file" className="hidden" accept=".csv,.json,.log,.txt" onChange={handleUpload} disabled={uploading} />
            </label>
            <button onClick={handleSimulate} disabled={simulating} className="btn-primary">
              <MdFlashOn size={16} />
              {simulating ? 'Generating…' : 'Simulate Logs'}
            </button>
            <button onClick={fetchLogs} className="btn-secondary"><MdRefresh size={16} /></button>
          </div>
        }
      />

      {/* Filters */}
      <div className="sw-card flex flex-wrap gap-3 items-center">
        <MdFilterList className="text-[#64748b]" size={18} />
        {[
          { key:'severity',    opts:SEVERITIES,    label:'All Severities' },
          { key:'event_type',  opts:EVENT_TYPES,   label:'All Event Types' },
          { key:'source',      opts:SOURCES,       label:'All Sources' },
          { key:'is_malicious',opts:['','true','false'], label:'Malicious Filter' },
        ].map(({ key, opts, label }) => (
          <select key={key} value={filters[key]}
            onChange={e => { setFilters(f=>({...f,[key]:e.target.value})); setPage(1) }}
            className="sw-select w-auto text-xs"
          >
            <option value="">{label}</option>
            {opts.filter(o=>o).map(o=><option key={o} value={o}>{o.replace('_',' ')}</option>)}
          </select>
        ))}
        {Object.values(filters).some(Boolean) && (
          <button onClick={() => { setFilters({severity:'',event_type:'',source:'',is_malicious:''}); setPage(1) }}
            className="text-xs text-red-400 hover:text-red-300">Clear filters</button>
        )}
      </div>

      {/* Table */}
      <div className="sw-card p-0 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="sw-table">
            <thead><tr>
              <th>Timestamp</th><th>Severity</th><th>Event Type</th>
              <th>Source IP</th><th>Hostname</th><th>Username</th>
              <th>Source</th><th>Message</th><th>MITRE</th><th></th>
            </tr></thead>
            <tbody>
              {loading ? (
                Array.from({length:10}).map((_,i)=>(
                  <tr key={i}><td colSpan={10}>
                    <div className="h-4 bg-[#1e293b] rounded animate-pulse my-1 mx-2" />
                  </td></tr>
                ))
              ) : logs.length === 0 ? (
                <tr><td colSpan={10} className="text-center py-16 text-[#475569]">
                  No logs found — generate simulated data to get started
                </td></tr>
              ) : logs.map(log => (
                <tr key={log._id} onClick={() => setSelected(log)}>
                  <td className="text-xs font-mono text-[#64748b] whitespace-nowrap">
                    {log.timestamp ? format(new Date(log.timestamp),'MM/dd HH:mm:ss') : '—'}
                  </td>
                  <td><SeverityBadge severity={log.severity} /></td>
                  <td className="text-xs text-[#94a3b8]">{log.event_type?.replace(/_/g,' ')}</td>
                  <td className={`text-xs font-mono ${log.is_malicious?'text-red-400':'text-[#94a3b8]'}`}>{log.source_ip || '—'}</td>
                  <td className="text-xs text-[#94a3b8]">{log.hostname || '—'}</td>
                  <td className="text-xs text-[#94a3b8]">{log.username || '—'}</td>
                  <td><span className="text-xs bg-[#1e293b] text-[#64748b] px-2 py-0.5 rounded font-mono">{log.source}</span></td>
                  <td className="text-xs text-[#94a3b8] max-w-xs truncate">{log.message}</td>
                  <td className="text-xs font-mono text-blue-400">{log.mitre_technique || '—'}</td>
                  <td><MdOpenInNew size={14} className="text-[#475569] hover:text-blue-400" /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        <div className="flex items-center justify-between px-4 py-3 border-t border-[#1e293b]">
          <span className="text-xs text-[#64748b]">
            Showing {((page-1)*PAGE_SIZE)+1}–{Math.min(page*PAGE_SIZE, total)} of {total.toLocaleString()}
          </span>
          <div className="flex gap-1">
            <button disabled={page<=1} onClick={()=>setPage(p=>p-1)}
              className="px-3 py-1.5 text-xs rounded-lg bg-[#1e293b] text-[#94a3b8] disabled:opacity-40 hover:bg-[#334155]">← Prev</button>
            <span className="px-3 py-1.5 text-xs text-[#64748b]">{page} / {totalPages}</span>
            <button disabled={page>=totalPages} onClick={()=>setPage(p=>p+1)}
              className="px-3 py-1.5 text-xs rounded-lg bg-[#1e293b] text-[#94a3b8] disabled:opacity-40 hover:bg-[#334155]">Next →</button>
          </div>
        </div>
      </div>

      {/* Log Detail Modal */}
      {selected && (
        <div className="fixed inset-0 bg-black/60 backdrop-blur-sm z-50 flex items-center justify-center p-4" onClick={()=>setSelected(null)}>
          <div className="bg-[#0f172a] border border-[#1e293b] rounded-2xl p-6 max-w-2xl w-full max-h-[85vh] overflow-y-auto animate-fade-in" onClick={e=>e.stopPropagation()}>
            <div className="flex justify-between items-start mb-4">
              <div>
                <h2 className="text-lg font-bold text-white">Log Entry Detail</h2>
                <p className="text-xs text-[#64748b] font-mono mt-0.5">{selected._id}</p>
              </div>
              <button onClick={()=>setSelected(null)} className="text-[#475569] hover:text-white text-xl">×</button>
            </div>
            <div className="grid grid-cols-2 gap-4 text-sm">
              {[
                ['Timestamp',    selected.timestamp ? format(new Date(selected.timestamp),'yyyy-MM-dd HH:mm:ss') : '—'],
                ['Severity',     selected.severity],
                ['Event Type',   selected.event_type],
                ['Source',       selected.source],
                ['Source IP',    selected.source_ip || '—'],
                ['Destination IP', selected.destination_ip || '—'],
                ['Hostname',     selected.hostname || '—'],
                ['Username',     selected.username || '—'],
                ['Event ID',     selected.event_id || '—'],
                ['Country',      selected.source_country || '—'],
                ['MITRE Technique', selected.mitre_technique || '—'],
                ['MITRE Tactic', selected.mitre_tactic || '—'],
                ['Is Malicious', selected.is_malicious ? '⚠ YES' : 'No'],
                ['Confidence',   selected.confidence_score ? `${(selected.confidence_score*100).toFixed(1)}%` : '—'],
              ].map(([k,v])=>(
                <div key={k} className="bg-[#0a0f1e] rounded-lg p-3 border border-[#1e293b]">
                  <p className="text-xs text-[#64748b] mb-0.5">{k}</p>
                  <p className={`text-sm font-medium ${k==='Is Malicious'&&String(v).includes('YES')?'text-red-400':'text-white'}`}>{String(v)}</p>
                </div>
              ))}
            </div>
            {selected.message && (
              <div className="mt-4 bg-[#0a0f1e] rounded-lg p-4 border border-[#1e293b]">
                <p className="text-xs text-[#64748b] mb-1">Message</p>
                <p className="text-sm text-[#94a3b8] font-mono break-all">{selected.message}</p>
              </div>
            )}
            {selected.threat_indicators?.length > 0 && (
              <div className="mt-4">
                <p className="text-xs text-[#64748b] mb-2">Threat Indicators</p>
                <div className="flex flex-wrap gap-2">
                  {selected.threat_indicators.map(t=>(
                    <span key={t} className="text-xs bg-red-500/10 border border-red-500/30 text-red-400 px-2.5 py-1 rounded-full">{t}</span>
                  ))}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  )
}
