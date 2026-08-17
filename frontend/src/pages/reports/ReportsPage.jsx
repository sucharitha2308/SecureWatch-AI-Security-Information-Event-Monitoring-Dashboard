import { useState, useCallback } from 'react'
import { MdAssignment, MdDownload, MdRefresh, MdPictureAsPdf, MdTableChart } from 'react-icons/md'
import { reportsAPI } from '../../services/api'
import { usePolling } from '../../hooks/usePolling'
import PageHeader from '../../components/common/PageHeader'
import toast from 'react-hot-toast'

const REPORT_TYPES = [
  { id:'daily',   label:'Daily Report',         desc:'Last 24 hours security summary',      days:1,  icon:'📅' },
  { id:'weekly',  label:'Weekly Report',         desc:'7-day comprehensive security report', days:7,  icon:'📊' },
  { id:'monthly', label:'Monthly Report',        desc:'30-day executive security overview',  days:30, icon:'📋' },
]

const EXPORT_TYPES = [
  { id:'alerts', label:'Alerts Export', desc:'All alerts as CSV' },
  { id:'logs',   label:'Logs Export',   desc:'Security logs as CSV' },
]

export default function ReportsPage() {
  const [reportFiles, setReportFiles] = useState([])
  const [generating,  setGenerating]  = useState(null)
  const [exporting,   setExporting]   = useState(null)

  const fetchReports = useCallback(async () => {
    try {
      const { data } = await reportsAPI.list()
      setReportFiles(data.reports || [])
    } catch {}
  }, [])

  usePolling(fetchReports, 30000)

  const handleGeneratePDF = async (type, days) => {
    setGenerating(type)
    toast.loading(`Generating ${type} report...`, { id:'gen' })
    try {
      const res = await reportsAPI.generatePDF(type, days)
      const url = URL.createObjectURL(new Blob([res.data], { type:'application/pdf' }))
      const a   = document.createElement('a')
      a.href    = url
      a.download = `securewatch_${type}_report.pdf`
      a.click()
      URL.revokeObjectURL(url)
      toast.success('Report downloaded!', { id:'gen' })
      fetchReports()
    } catch {
      toast.error('Report generation failed — ensure backend is running', { id:'gen' })
    } finally { setGenerating(null) }
  }

  const handleExportCSV = async (type, days=7) => {
    setExporting(type)
    toast.loading(`Exporting ${type}...`, { id:'exp' })
    try {
      const res = await reportsAPI.generateCSV(type, days)
      const url = URL.createObjectURL(new Blob([res.data], { type:'text/csv' }))
      const a   = document.createElement('a')
      a.href    = url
      a.download = `securewatch_${type}_export.csv`
      a.click()
      URL.revokeObjectURL(url)
      toast.success('CSV exported!', { id:'exp' })
    } catch { toast.error('Export failed', { id:'exp' }) }
    finally { setExporting(null) }
  }

  return (
    <div className="space-y-6">
      <PageHeader icon={MdAssignment} title="Reports & Exports"
        subtitle="Generate PDF security reports and CSV data exports"
        actions={<button onClick={fetchReports} className="btn-secondary"><MdRefresh size={16}/></button>}
      />

      {/* PDF Reports */}
      <div className="sw-card">
        <h3 className="text-sm font-semibold text-white mb-5 flex items-center gap-2">
          <MdPictureAsPdf className="text-red-400" size={18}/>PDF Security Reports
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {REPORT_TYPES.map(rt => (
            <div key={rt.id} className="bg-[#0a0f1e] border border-[#1e293b] rounded-xl p-5 hover:border-blue-500/30 transition-colors">
              <div className="text-3xl mb-3">{rt.icon}</div>
              <h4 className="text-sm font-semibold text-white mb-1">{rt.label}</h4>
              <p className="text-xs text-[#64748b] mb-4">{rt.desc}</p>
              <button
                onClick={() => handleGeneratePDF(rt.id, rt.days)}
                disabled={generating === rt.id}
                className="w-full btn-primary justify-center"
              >
                <MdDownload size={16}/>
                {generating === rt.id ? 'Generating...' : 'Download PDF'}
              </button>
            </div>
          ))}
        </div>
      </div>

      {/* CSV Exports */}
      <div className="sw-card">
        <h3 className="text-sm font-semibold text-white mb-5 flex items-center gap-2">
          <MdTableChart className="text-emerald-400" size={18}/>CSV Data Exports
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {EXPORT_TYPES.map(et => (
            <div key={et.id} className="bg-[#0a0f1e] border border-[#1e293b] rounded-xl p-5">
              <h4 className="text-sm font-semibold text-white mb-1">{et.label}</h4>
              <p className="text-xs text-[#64748b] mb-4">{et.desc}</p>
              <div className="flex gap-2">
                {[7,30].map(days=>(
                  <button key={days}
                    onClick={() => handleExportCSV(et.id, days)}
                    disabled={exporting === et.id}
                    className="btn-secondary text-xs flex-1 justify-center"
                  >
                    <MdDownload size={14}/> Last {days}d
                  </button>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Generated files */}
      {reportFiles.length > 0 && (
        <div className="sw-card">
          <h3 className="text-sm font-semibold text-white mb-4">Generated Reports</h3>
          <div className="space-y-2">
            {reportFiles.map(f => (
              <div key={f.filename} className="flex items-center justify-between p-3 bg-[#0a0f1e] border border-[#1e293b] rounded-xl">
                <div className="flex items-center gap-3">
                  <span className="text-2xl">{f.type==='pdf'?'📄':'📊'}</span>
                  <div>
                    <p className="text-sm font-medium text-white font-mono">{f.filename}</p>
                    <p className="text-xs text-[#64748b]">{f.size_kb} KB</p>
                  </div>
                </div>
                <span className={`text-xs px-2.5 py-1 rounded-full font-semibold border
                  ${f.type==='pdf'?'bg-red-500/10 text-red-400 border-red-500/20':'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'}`}>
                  {f.type.toUpperCase()}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
