import { useState, useEffect } from 'react';
import { getAlerts, updateAlert, getAlertStats } from '../api';
import { Bell, Check, Eye, X, Clock } from 'lucide-react';

const formatDate = (ts) => {
  try {
    return new Date(ts).toLocaleString([], {
      month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'
    });
  } catch { return ts; }
};

export default function Alerts() {
  const [alerts, setAlerts] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pages, setPages] = useState(1);
  const [loading, setLoading] = useState(true);
  const [stats, setStats] = useState(null);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [statusFilter, setStatusFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');

  useEffect(() => { loadData(); }, [page, statusFilter, severityFilter]);

  const loadData = async () => {
    setLoading(true);
    try {
      const params = { page, per_page: 50 };
      if (statusFilter) params.status = statusFilter;
      if (severityFilter) params.severity = severityFilter;
      const [alertsRes, statsRes] = await Promise.all([
        getAlerts(params),
        getAlertStats(),
      ]);
      setAlerts(alertsRes.data.alerts);
      setTotal(alertsRes.data.total);
      setPages(alertsRes.data.pages);
      setStats(statsRes.data);
    } catch (err) {
      console.error('Alerts load error:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleUpdateStatus = async (id, status) => {
    try {
      await updateAlert(id, { status });
      loadData();
      if (selectedAlert?.id === id) {
        setSelectedAlert({ ...selectedAlert, status });
      }
    } catch (err) {
      console.error('Update error:', err);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h2>Security Alerts</h2>
          <p>{total} alerts total • {stats?.open || 0} open</p>
        </div>
      </div>

      {/* Quick Stats */}
      {stats && (
        <div className="stat-grid" style={{ marginBottom: 'var(--space-lg)' }}>
          {[
            { label: 'Open', value: stats.open, color: 'red', icon: Bell },
            { label: 'Critical', value: stats.by_severity?.critical || 0, color: 'red', icon: Bell },
            { label: 'Acknowledged', value: stats.acknowledged, color: 'purple', icon: Eye },
            { label: 'Resolved', value: stats.resolved, color: 'green', icon: Check },
          ].map((item, i) => (
            <div key={i} className={`stat-card ${item.color}`}>
              <div className={`stat-icon ${item.color}`}><item.icon size={22} /></div>
              <div>
                <div className="stat-value">{item.value}</div>
                <div className="stat-label">{item.label}</div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Filters */}
      <div className="filter-bar">
        <select className="filter-select" value={statusFilter} onChange={e => { setStatusFilter(e.target.value); setPage(1); }}>
          <option value="">All Statuses</option>
          <option value="open">Open</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="resolved">Resolved</option>
        </select>
        <select className="filter-select" value={severityFilter} onChange={e => { setSeverityFilter(e.target.value); setPage(1); }}>
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
      </div>

      {loading ? (
        <div className="loading-container"><div className="spinner" /></div>
      ) : (
        <div className="card" style={{ padding: 0 }}>
          <div className="data-table-container">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Created</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Title</th>
                  <th>Rule</th>
                  <th>Risk</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map(alert => (
                  <tr key={alert.id} onClick={() => setSelectedAlert(alert)}>
                    <td className="timestamp-cell">{formatDate(alert.created_at)}</td>
                    <td><span className={`severity-badge ${alert.severity}`}>{alert.severity}</span></td>
                    <td><span className={`status-badge ${alert.status}`}>{alert.status}</span></td>
                    <td style={{ fontWeight: 500, maxWidth: 300, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {alert.title}
                    </td>
                    <td style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>{alert.rule_name}</td>
                    <td>
                      <span style={{
                        fontFamily: 'var(--font-mono)', fontWeight: 600, fontSize: '0.82rem',
                        color: alert.risk_score >= 80 ? 'var(--critical)' : alert.risk_score >= 50 ? 'var(--medium)' : 'var(--low)'
                      }}>
                        {Math.round(alert.risk_score)}
                      </span>
                    </td>
                    <td onClick={e => e.stopPropagation()}>
                      <div style={{ display: 'flex', gap: '4px' }}>
                        {alert.status === 'open' && (
                          <button className="btn btn-secondary btn-sm" onClick={() => handleUpdateStatus(alert.id, 'acknowledged')}>
                            <Eye size={12} /> Ack
                          </button>
                        )}
                        {alert.status !== 'resolved' && (
                          <button className="btn btn-secondary btn-sm" onClick={() => handleUpdateStatus(alert.id, 'resolved')}>
                            <Check size={12} /> Resolve
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="pagination">
            <button disabled={page <= 1} onClick={() => setPage(p => p - 1)}>Previous</button>
            <span className="pagination-info">Page {page} of {pages}</span>
            <button disabled={page >= pages} onClick={() => setPage(p => p + 1)}>Next</button>
          </div>
        </div>
      )}

      {/* Detail Panel */}
      {selectedAlert && (
        <>
          <div className="detail-panel-overlay" onClick={() => setSelectedAlert(null)} />
          <div className="detail-panel">
            <div className="detail-header">
              <h3>Alert #{selectedAlert.id}</h3>
              <button className="btn-icon" onClick={() => setSelectedAlert(null)}><X size={20} /></button>
            </div>

            <div style={{ marginBottom: '16px', display: 'flex', gap: '8px', alignItems: 'center' }}>
              <span className={`severity-badge ${selectedAlert.severity}`}>{selectedAlert.severity}</span>
              <span className={`status-badge ${selectedAlert.status}`}>{selectedAlert.status}</span>
            </div>

            <h4 style={{ fontSize: '1rem', marginBottom: '8px' }}>{selectedAlert.title}</h4>
            <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', lineHeight: 1.6, marginBottom: '16px' }}>
              {selectedAlert.description}
            </p>

            {[
              ['Rule', selectedAlert.rule_name],
              ['Risk Score', selectedAlert.risk_score],
              ['Source IP', selectedAlert.source_ip],
              ['Username', selectedAlert.username],
              ['Created', formatDate(selectedAlert.created_at)],
              ['Acknowledged', selectedAlert.acknowledged_at ? formatDate(selectedAlert.acknowledged_at) : null],
              ['Resolved', selectedAlert.resolved_at ? formatDate(selectedAlert.resolved_at) : null],
              ['Related Events', selectedAlert.event_ids?.length || 0],
            ].filter(([, v]) => v != null).map(([label, value]) => (
              <div className="detail-field" key={label}>
                <span className="label">{label}</span>
                <span className="value">{String(value)}</span>
              </div>
            ))}

            <div className="alert-actions">
              {selectedAlert.status === 'open' && (
                <button className="btn btn-primary btn-sm" onClick={() => handleUpdateStatus(selectedAlert.id, 'acknowledged')}>
                  <Eye size={14} /> Acknowledge
                </button>
              )}
              {selectedAlert.status !== 'resolved' && (
                <button className="btn btn-secondary btn-sm" onClick={() => handleUpdateStatus(selectedAlert.id, 'resolved')}>
                  <Check size={14} /> Resolve
                </button>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
