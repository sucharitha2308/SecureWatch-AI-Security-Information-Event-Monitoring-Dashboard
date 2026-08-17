import { useState, useEffect } from 'react'
import { useParams, useNavigate } from 'react-router-dom'
import { MdArrowBack, MdWarning, MdAdd, MdPerson, MdSend } from 'react-icons/md'
import { format } from 'date-fns'
import { alertsAPI, incidentsAPI } from '../../services/api'
import { useAuth } from '../../context/AuthContext'
import SeverityBadge from '../../components/common/SeverityBadge'
import StatusBadge from '../../components/common/StatusBadge'
import toast from 'react-hot-toast'

const MITRE_BASE = 'https://attack.mitre.org/techniques/'

export default function AlertDetailPage() {
  const { id }     = useParams()
  const navigate   = useNavigate()
  const { user }   = useAuth()
  const [alert,    setAlert]    = useState(null)
  const [loading,  setLoading]  = useState(true)
  const [note,     setNote]     = useState('')
  const [addingNote, setAddingNote] = useState(false)
  const [creating, setCreating] = useState(false)

  useEffect(() => {
    alertsAPI.get(id)
      .then(r => setAlert(r.data))
      .catch(() => toast.error('Alert not found'))
      .finally(() => setLoading(false))
  }, [id])

  const handleStatusChange = async (status) => {
    try {
      await alertsAPI.update(id, { status })
      setAlert(a => ({ ...a, status }))
      toast.success(`Status → ${status}`)
    } catch { toast.error('Update failed') }
  }

  const handleAddNote = async () => {
    if (!note.trim()) return
    setAddingNote(true)
    try {
      await alertsAPI.addNote(id, { note })
      setAlert(a => ({
        ...a,
        notes: [...(a.notes||[]), {
          analyst_name: user.full_name,
          note,
          timestamp: new Date().toISOString(),
        }],
      }))
      setNote('')
      toast.success('Note added')
    } catch { toast.error('Failed to add note') }
    finally { setAddingNote(false) }
  }

  const handleCreateIncident = async () => {
    if (!alert) return
    setCreating(true)
    try {
      const { data } = await incidentsAPI.create({
        title: `Incident from Alert: ${alert.title}`,
        description: alert.description,
        severity: alert.severity,
        incident_type: alert.alert_type,
        alert_ids: [alert.alert_id || alert._id],
        affected_systems: alert.hostname ? [alert.hostname] : [],
        affected_users:   alert.username ? [alert.username] : [],
      })
      toast.success(`Incident created: ${data.incident_id}`)
      navigate(`/incidents/${data.incident_id}`)
    } catch { toast.error('Failed to create incident') }
    finally { setCreating(false) }
  }

  if (loading) return (
    <div className="flex items-center justify-center h-64">
      <div className="w-8 h-8 border-2 border-blue-500 border-t-transparent rounded-full animate-spin" />
    </div>
  )
  if (!alert) return <div className="sw-card text-center py-20 text-[#64748b]">Alert not found</div>

  return (
    <div className="space-y-6 max-w-5xl">
      {/* Header */}
      <div className="flex items-start gap-4">
        <button onClick={() => navigate('/alerts')}
          className="mt-1 text-[#64748b] hover:text-white transition-colors p-2 rounded-lg hover:bg-[#1e293b]">
          <MdArrowBack size={20} />
        </button>
        <div className="flex-1">
          <div className="flex items-center gap-3 flex-wrap mb-2">
            <SeverityBadge severity={alert.severity} />
            <StatusBadge   status={alert.status} />
            <span className="text-xs font-mono text-[#475569]">{alert.alert_id}</span>
          </div>
          <h1 className="text-xl font-bold text-white">{alert.title}</h1>
          <p className="text-sm text-[#64748b] mt-1">{alert.description}</p>
        </div>
      </div>

      {/* Action buttons */}
      <div className="flex flex-wrap gap-2">
        {alert.status === 'open' && (
          <button onClick={() => handleStatusChange('investigating')} className="btn-secondary text-yellow-400 border-yellow-500/30">
            Start Investigation
          </button>
        )}
        {['open','investigating'].includes(alert.status) && (
          <button onClick={() => handleStatusChange('resolved')} className="btn-success">Resolve Alert</button>
        )}
        {['open','investigating'].includes(alert.status) && (
          <button onClick={() => handleStatusChange('false_positive')} className="btn-secondary text-purple-400">
            Mark False Positive
          </button>
        )}
        <button onClick={() => alertsAPI.escalate(alert.alert_id||alert._id,'Needs senior review').then(()=>toast.success('Escalated'))}
          className="btn-secondary text-cyan-400">Escalate</button>
        <button onClick={handleCreateIncident} disabled={creating} className="btn-primary ml-auto">
          <MdAdd size={16} /> {creating ? 'Creating...' : 'Create Incident'}
        </button>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left: Details */}
        <div className="lg:col-span-2 space-y-5">
          {/* Network info */}
          <div className="sw-card">
            <h3 className="text-sm font-semibold text-white mb-4">Alert Details</h3>
            <div className="grid grid-cols-2 gap-4">
              {[
                ['Alert Type',    alert.alert_type?.replace(/_/g,' ')],
                ['Timestamp',     alert.timestamp ? format(new Date(alert.timestamp),'yyyy-MM-dd HH:mm:ss UTC') : '—'],
                ['Source IP',     alert.source_ip || '—'],
                ['Destination IP',alert.destination_ip || '—'],
                ['Hostname',      alert.hostname || '—'],
                ['Username',      alert.username || '—'],
                ['Country',       alert.source_country || '—'],
                ['Protocol',      alert.protocol || '—'],
                ['Rule',          alert.rule_name || '—'],
                ['Confidence',    alert.confidence_score ? `${(alert.confidence_score*100).toFixed(0)}%` : '—'],
              ].map(([k,v]) => (
                <div key={k} className="bg-[#0a0f1e] rounded-lg p-3 border border-[#1e293b]">
                  <p className="text-xs text-[#64748b] mb-1">{k}</p>
                  <p className="text-sm font-mono text-white">{v}</p>
                </div>
              ))}
            </div>
          </div>

          {/* MITRE ATT&CK */}
          {alert.mitre && (
            <div className="sw-card border border-cyan-500/20 bg-cyan-500/5">
              <h3 className="text-sm font-semibold text-cyan-400 mb-3">MITRE ATT&CK</h3>
              <div className="flex items-start gap-4">
                <div className="bg-cyan-500/10 border border-cyan-500/30 rounded-xl p-4 text-center min-w-[100px]">
                  <p className="text-lg font-bold text-cyan-400 font-mono">{alert.mitre.technique_id}</p>
                  <p className="text-xs text-[#64748b] mt-1">Technique</p>
                </div>
                <div className="flex-1">
                  <p className="text-sm font-semibold text-white">{alert.mitre.technique_name}</p>
                  <p className="text-xs text-[#64748b] mt-1">Tactic: <span className="text-cyan-400">{alert.mitre.tactic}</span></p>
                  <a href={`${MITRE_BASE}${alert.mitre.technique_id?.replace('.','/')}`}
                    target="_blank" rel="noreferrer"
                    className="text-xs text-blue-400 hover:underline mt-2 inline-block">
                    View on MITRE ATT&CK →
                  </a>
                </div>
              </div>
            </div>
          )}

          {/* Investigation notes */}
          <div className="sw-card">
            <h3 className="text-sm font-semibold text-white mb-4">Investigation Notes</h3>
            <div className="space-y-3 mb-4 max-h-60 overflow-y-auto">
              {(!alert.notes || alert.notes.length === 0) ? (
                <p className="text-xs text-[#475569] text-center py-4">No notes yet</p>
              ) : alert.notes.map((n, i) => (
                <div key={i} className="bg-[#0a0f1e] rounded-xl p-3 border border-[#1e293b]">
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-xs font-medium text-blue-400 flex items-center gap-1">
                      <MdPerson size={12} />{n.analyst_name}
                    </span>
                    <span className="text-xs text-[#475569]">
                      {n.timestamp ? format(new Date(n.timestamp),'MM/dd HH:mm') : ''}
                    </span>
                  </div>
                  <p className="text-sm text-[#94a3b8]">{n.note}</p>
                </div>
              ))}
            </div>
            <div className="flex gap-2">
              <input value={note} onChange={e=>setNote(e.target.value)}
                onKeyDown={e=>e.key==='Enter'&&handleAddNote()}
                placeholder="Add investigation note..." className="sw-input flex-1 text-sm" />
              <button onClick={handleAddNote} disabled={addingNote||!note.trim()} className="btn-primary px-3">
                <MdSend size={16} />
              </button>
            </div>
          </div>
        </div>

        {/* Right: Metadata */}
        <div className="space-y-5">
          <div className="sw-card">
            <h3 className="text-sm font-semibold text-white mb-4">Risk Score</h3>
            <div className="text-center py-4">
              <div className={`text-5xl font-bold font-mono mb-2 ${
                alert.risk_score>80?'text-red-400':alert.risk_score>50?'text-yellow-400':'text-emerald-400'}`}>
                {alert.risk_score?.toFixed(0)||'—'}
              </div>
              <p className="text-xs text-[#64748b]">out of 100</p>
              <div className="mt-3 progress-bar">
                <div className={`progress-fill ${alert.risk_score>80?'bg-red-500':alert.risk_score>50?'bg-yellow-500':'bg-emerald-500'}`}
                  style={{ width:`${Math.min(alert.risk_score||0, 100)}%` }} />
              </div>
            </div>
          </div>

          {alert.assigned_analyst_name && (
            <div className="sw-card">
              <h3 className="text-sm font-semibold text-white mb-3">Assigned To</h3>
              <div className="flex items-center gap-3">
                <div className="w-9 h-9 rounded-full bg-blue-600 flex items-center justify-center text-white font-bold text-sm">
                  {alert.assigned_analyst_name[0]}
                </div>
                <div>
                  <p className="text-sm font-medium text-white">{alert.assigned_analyst_name}</p>
                  <p className="text-xs text-[#64748b]">
                    {alert.assigned_at ? format(new Date(alert.assigned_at),'MMM d, HH:mm') : 'Assigned'}
                  </p>
                </div>
              </div>
            </div>
          )}

          <div className="sw-card">
            <h3 className="text-sm font-semibold text-white mb-3">Tags</h3>
            <div className="flex flex-wrap gap-2">
              {(alert.tags||[]).length === 0 ? (
                <p className="text-xs text-[#475569]">No tags</p>
              ) : (alert.tags||[]).map(t=>(
                <span key={t} className="text-xs bg-[#1e293b] text-[#94a3b8] px-2.5 py-1 rounded-full border border-[#334155]">{t}</span>
              ))}
            </div>
          </div>

          <div className="sw-card">
            <h3 className="text-sm font-semibold text-white mb-3">Timeline</h3>
            <div className="space-y-2 text-xs text-[#64748b]">
              <div className="flex justify-between"><span>Created</span><span className="text-[#94a3b8]">{alert.created_at?format(new Date(alert.created_at),'MMM d, HH:mm'):'—'}</span></div>
              <div className="flex justify-between"><span>Updated</span><span className="text-[#94a3b8]">{alert.updated_at?format(new Date(alert.updated_at),'MMM d, HH:mm'):'—'}</span></div>
              {alert.resolved_at && <div className="flex justify-between"><span>Resolved</span><span className="text-emerald-400">{format(new Date(alert.resolved_at),'MMM d, HH:mm')}</span></div>}
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
