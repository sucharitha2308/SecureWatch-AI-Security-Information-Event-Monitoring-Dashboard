import { useState, useCallback } from 'react'
import { MdSmartToy, MdRefresh, MdPlayArrow, MdWarning } from 'react-icons/md'
import { RadialBarChart, RadialBar, ResponsiveContainer, Tooltip } from 'recharts'
import { mlAPI } from '../../services/api'
import { usePolling } from '../../hooks/usePolling'
import PageHeader from '../../components/common/PageHeader'
import toast from 'react-hot-toast'

export default function MLPage() {
  const [analysis, setAnalysis] = useState(null)
  const [status,   setStatus]   = useState(null)
  const [loading,  setLoading]  = useState(true)
  const [training, setTraining] = useState(false)

  const fetchData = useCallback(async () => {
    try {
      const [a, s] = await Promise.all([mlAPI.currentAnomaly(), mlAPI.modelStatus()])
      setAnalysis(a.data); setStatus(s.data)
    } catch {} finally { setLoading(false) }
  }, [])

  usePolling(fetchData, 15000)

  const handleRetrain = async () => {
    setTraining(true)
    try {
      const { data } = await mlAPI.retrain()
      if (data.success) toast.success(`Model retrained on ${data.training_samples} samples`)
      else toast.error(data.message||'Not enough training data')
      fetchData()
    } catch { toast.error('Retraining failed') }
    finally { setTraining(false) }
  }

  const conf  = analysis ? Math.round(analysis.confidence_score * 100) : 0
  const risk  = analysis?.risk_level || 'low'
  const isAnom = analysis?.is_anomaly || false

  const radialData = [{ name:'Confidence', value: conf, fill: isAnom ? '#ef4444' : '#10b981' }]

  return (
    <div className="space-y-6">
      <PageHeader icon={MdSmartToy} title="AI / ML Anomaly Detection"
        subtitle="Isolation Forest-based behavioral anomaly detection engine"
        actions={
          <div className="flex gap-2">
            <button onClick={fetchData} className="btn-secondary"><MdRefresh size={16}/></button>
            <button onClick={handleRetrain} disabled={training} className="btn-primary">
              <MdPlayArrow size={16}/>{training?'Training...':'Retrain Model'}
            </button>
          </div>
        }
      />

      {/* Model Status Card */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-5">
        <div className={`sw-card border ${isAnom?'border-red-500/40 bg-red-500/5':'border-emerald-500/30 bg-emerald-500/5'}`}>
          <p className="text-xs font-semibold text-[#64748b] uppercase tracking-wider mb-3">Current Window Status</p>
          <div className="flex items-center gap-4">
            <div className={`w-14 h-14 rounded-2xl flex items-center justify-center ${isAnom?'bg-red-500/20':'bg-emerald-500/20'}`}>
              <MdWarning size={28} className={isAnom?'text-red-400':'text-emerald-400'}/>
            </div>
            <div>
              <p className={`text-xl font-bold ${isAnom?'text-red-400':'text-emerald-400'}`}>
                {isAnom ? 'ANOMALY DETECTED' : 'NORMAL BEHAVIOR'}
              </p>
              <p className="text-xs text-[#64748b] mt-0.5 capitalize">Risk Level: <span className={
                risk==='critical'?'text-red-400':risk==='high'?'text-orange-400':risk==='medium'?'text-yellow-400':'text-emerald-400'
              }>{risk}</span></p>
            </div>
          </div>
        </div>

        <div className="sw-card flex items-center justify-center">
          <ResponsiveContainer width={160} height={160}>
            <RadialBarChart innerRadius={40} outerRadius={70} data={radialData} startAngle={90} endAngle={-270}>
              <RadialBar dataKey="value" cornerRadius={6} background={{fill:'#1e293b'}}/>
              <text x="50%" y="50%" textAnchor="middle" dominantBaseline="middle"
                className="text-3xl font-bold" fill={isAnom?'#ef4444':'#10b981'}
                style={{fontSize:28,fontFamily:'monospace',fontWeight:700}}>
                {conf}%
              </text>
              <text x="50%" y="62%" textAnchor="middle" dominantBaseline="middle"
                fill="#64748b" style={{fontSize:10}}>Confidence</text>
            </RadialBarChart>
          </ResponsiveContainer>
        </div>

        <div className="sw-card">
          <p className="text-xs font-semibold text-[#64748b] uppercase tracking-wider mb-3">Model Info</p>
          <div className="space-y-2">
            {[
              ['Type',        status?.model_type||'IsolationForest'],
              ['Status',      status?.is_trained?'✓ Trained':'⚠ Using Heuristics'],
              ['Threshold',   `${((status?.threshold||0.85)*100).toFixed(0)}%`],
              ['Window',      '15 minutes'],
              ['Features',    `${status?.features?.length||12} dimensions`],
            ].map(([k,v])=>(
              <div key={k} className="flex justify-between text-sm">
                <span className="text-[#64748b]">{k}</span>
                <span className="text-white font-mono">{v}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Window Stats */}
      {analysis?.window_stats && (
        <div className="sw-card">
          <h3 className="text-sm font-semibold text-white mb-4">Current 15-Minute Window Statistics</h3>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            {[
              ['Failed Logins',       analysis.window_stats.failed_logins,       '#f97316'],
              ['Successful Logins',   analysis.window_stats.successful_logins,   '#10b981'],
              ['Distinct IPs',        analysis.window_stats.distinct_ips,        '#3b82f6'],
              ['Malicious Hits',      analysis.window_stats.malicious_ip_hits,   '#ef4444'],
              ['Port Scans',          analysis.window_stats.port_scans,          '#f59e0b'],
              ['Data Transfers',      analysis.window_stats.data_transfers,      '#8b5cf6'],
              ['Privilege Escalations', analysis.window_stats.privilege_escalations, '#ec4899'],
              ['Distinct Users',      analysis.window_stats.distinct_usernames,  '#06b6d4'],
            ].map(([label, val, color])=>(
              <div key={label} className="bg-[#0a0f1e] border border-[#1e293b] rounded-xl p-4">
                <p className="text-xs text-[#64748b] mb-1.5">{label}</p>
                <p className="text-2xl font-bold font-mono" style={{color}}>{val||0}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Feature Importance */}
      {status?.features && (
        <div className="sw-card">
          <h3 className="text-sm font-semibold text-white mb-4">Model Features</h3>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
            {status.features.map((f, i) => (
              <div key={f} className="flex items-center gap-2 bg-[#0a0f1e] border border-[#1e293b] rounded-lg px-3 py-2">
                <span className="text-xs font-mono text-blue-400 w-5 text-right font-bold">{i+1}</span>
                <span className="text-xs text-[#94a3b8]">{f.replace(/_/g,' ')}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Info */}
      <div className="sw-card bg-blue-500/5 border-blue-500/20">
        <h3 className="text-sm font-semibold text-blue-400 mb-3">How It Works</h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs text-[#64748b]">
          <div className="space-y-1.5">
            <p className="font-semibold text-[#94a3b8]">1. Feature Extraction</p>
            <p>Every 15 minutes, the system extracts 12 behavioral features from security logs including login patterns, network activity, and time-based indicators.</p>
          </div>
          <div className="space-y-1.5">
            <p className="font-semibold text-[#94a3b8]">2. Isolation Forest</p>
            <p>The trained model uses an ensemble of decision trees to isolate anomalous data points. Points that are easier to isolate get higher anomaly scores.</p>
          </div>
          <div className="space-y-1.5">
            <p className="font-semibold text-[#94a3b8]">3. Alert Generation</p>
            <p>When the confidence score exceeds the 85% threshold, the ML engine triggers an anomaly alert which is correlated with other SIEM rules.</p>
          </div>
        </div>
      </div>
    </div>
  )
}
