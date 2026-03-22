import { useState, useEffect } from 'react';
import { getEvents, getEvent, exportEvents } from '../api';
import { Search, Download, X, ExternalLink } from 'lucide-react';
import { useNavigate } from 'react-router-dom';

const formatDate = (ts) => {
  try {
    return new Date(ts).toLocaleString([], {
      month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit'
    });
  } catch { return ts; }
};

export default function Events() {
  const [events, setEvents] = useState([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [pages, setPages] = useState(1);
  const [loading, setLoading] = useState(true);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const navigate = useNavigate();

  // Filters
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [eventType, setEventType] = useState('');
  const [timeRange, setTimeRange] = useState('24h');

  useEffect(() => {
    loadEvents();
  }, [page, severity, eventType, timeRange]);

  const loadEvents = async () => {
    setLoading(true);
    try {
      const params = { page, per_page: 50, range: timeRange };
      if (severity) params.severity = severity;
      if (eventType) params.event_type = eventType;
      if (search) params.search = search;
      const res = await getEvents(params);
      setEvents(res.data.events);
      setTotal(res.data.total);
      setPages(res.data.pages);
    } catch (err) {
      console.error('Events load error:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleSearch = (e) => {
    e.preventDefault();
    setPage(1);
    loadEvents();
  };

  const handleExport = async (format) => {
    try {
      const params = { range: timeRange, format };
      if (severity) params.severity = severity;
      if (eventType) params.event_type = eventType;
      const res = await exportEvents(params);
      if (format === 'csv') {
        const blob = new Blob([res.data], { type: 'text/csv' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url; a.download = 'events_export.csv'; a.click();
      } else {
        const blob = new Blob([JSON.stringify(res.data, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url; a.download = 'events_export.json'; a.click();
      }
    } catch (err) {
      console.error('Export error:', err);
    }
  };

  const openDetail = async (id) => {
    try {
      const res = await getEvent(id);
      setSelectedEvent(res.data.event);
    } catch (err) {
      console.error('Event detail error:', err);
    }
  };

  const pivotTo = (type, value) => {
    navigate(`/investigation?type=${type}&value=${value}`);
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h2>Security Events</h2>
          <p>{total.toLocaleString()} events found</p>
        </div>
        <div style={{ display: 'flex', gap: '8px' }}>
          <button className="btn btn-secondary" onClick={() => handleExport('csv')}>
            <Download size={16} /> CSV
          </button>
          <button className="btn btn-secondary" onClick={() => handleExport('json')}>
            <Download size={16} /> JSON
          </button>
        </div>
      </div>

      {/* Filters */}
      <form className="filter-bar" onSubmit={handleSearch}>
        <div style={{ position: 'relative', flex: 1, minWidth: 250 }}>
          <Search size={16} style={{ position: 'absolute', left: 12, top: '50%', transform: 'translateY(-50%)', color: 'var(--text-muted)' }} />
          <input
            className="filter-input"
            style={{ paddingLeft: 36, width: '100%' }}
            placeholder="Search events by IP, message, user..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <select className="filter-select" value={severity} onChange={e => { setSeverity(e.target.value); setPage(1); }}>
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="informational">Informational</option>
        </select>
        <select className="filter-select" value={eventType} onChange={e => { setEventType(e.target.value); setPage(1); }}>
          <option value="">All Types</option>
          <option value="auth">Authentication</option>
          <option value="firewall">Firewall</option>
          <option value="ids">IDS</option>
          <option value="web">Web</option>
          <option value="system">System</option>
        </select>
        <select className="filter-select" value={timeRange} onChange={e => { setTimeRange(e.target.value); setPage(1); }}>
          <option value="1h">Last Hour</option>
          <option value="6h">Last 6 Hours</option>
          <option value="24h">Last 24 Hours</option>
          <option value="7d">Last 7 Days</option>
          <option value="30d">Last 30 Days</option>
        </select>
        <button type="submit" className="btn btn-primary">Search</button>
      </form>

      {/* Table */}
      {loading ? (
        <div className="loading-container"><div className="spinner" /></div>
      ) : (
        <div className="card" style={{ padding: 0 }}>
          <div className="data-table-container">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Severity</th>
                  <th>Type</th>
                  <th>Source IP</th>
                  <th>Dest IP</th>
                  <th>Message</th>
                  <th>Risk</th>
                </tr>
              </thead>
              <tbody>
                {events.map(event => (
                  <tr key={event.id} onClick={() => openDetail(event.id)}>
                    <td className="timestamp-cell">{formatDate(event.timestamp)}</td>
                    <td><span className={`severity-badge ${event.severity}`}>{event.severity}</span></td>
                    <td style={{ textTransform: 'uppercase', fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-secondary)' }}>
                      {event.event_type}
                    </td>
                    <td className="ip-cell">{event.source_ip || '—'}</td>
                    <td className="ip-cell">{event.dest_ip || '—'}</td>
                    <td className="message-cell">{event.message}</td>
                    <td>
                      <span style={{
                        fontFamily: 'var(--font-mono)', fontSize: '0.8rem', fontWeight: 600,
                        color: event.risk_score >= 70 ? 'var(--critical)' : event.risk_score >= 40 ? 'var(--medium)' : 'var(--low)'
                      }}>
                        {event.risk_score}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          <div className="pagination">
            <button disabled={page <= 1} onClick={() => setPage(p => p - 1)}>Previous</button>
            <span className="pagination-info">Page {page} of {pages} ({total} total)</span>
            <button disabled={page >= pages} onClick={() => setPage(p => p + 1)}>Next</button>
          </div>
        </div>
      )}

      {/* Detail Panel */}
      {selectedEvent && (
        <>
          <div className="detail-panel-overlay" onClick={() => setSelectedEvent(null)} />
          <div className="detail-panel">
            <div className="detail-header">
              <h3>Event #{selectedEvent.id}</h3>
              <button className="btn-icon" onClick={() => setSelectedEvent(null)}><X size={20} /></button>
            </div>

            <div style={{ marginBottom: '16px' }}>
              <span className={`severity-badge ${selectedEvent.severity}`}>{selectedEvent.severity}</span>
              <span style={{ marginLeft: 8, textTransform: 'uppercase', fontSize: '0.78rem', fontWeight: 600, color: 'var(--text-muted)' }}>
                {selectedEvent.event_type}
              </span>
            </div>

            {[
              ['Timestamp', formatDate(selectedEvent.timestamp)],
              ['Source IP', selectedEvent.source_ip],
              ['Dest IP', selectedEvent.dest_ip],
              ['Source Port', selectedEvent.source_port],
              ['Dest Port', selectedEvent.dest_port],
              ['Protocol', selectedEvent.protocol],
              ['Category', selectedEvent.category],
              ['Hostname', selectedEvent.hostname],
              ['Username', selectedEvent.username],
              ['Country', selectedEvent.geo_country],
              ['City', selectedEvent.geo_city],
              ['Risk Score', selectedEvent.risk_score],
            ].filter(([, v]) => v != null).map(([label, value]) => (
              <div className="detail-field" key={label}>
                <span className="label">{label}</span>
                <span className="value">
                  {(label === 'Source IP' || label === 'Dest IP') && value ? (
                    <span style={{ cursor: 'pointer', color: 'var(--accent-cyan)' }} onClick={() => pivotTo('ip', value)}>
                      {value} <ExternalLink size={12} style={{ display: 'inline', verticalAlign: 'middle' }} />
                    </span>
                  ) : label === 'Username' && value ? (
                    <span style={{ cursor: 'pointer', color: 'var(--accent-cyan)' }} onClick={() => pivotTo('user', value)}>
                      {value} <ExternalLink size={12} style={{ display: 'inline', verticalAlign: 'middle' }} />
                    </span>
                  ) : String(value)}
                </span>
              </div>
            ))}

            <div style={{ marginTop: '16px' }}>
              <span className="label" style={{ fontSize: '0.8rem', color: 'var(--text-muted)', fontWeight: 500 }}>Message</span>
              <p style={{ fontSize: '0.85rem', marginTop: 4, lineHeight: 1.5 }}>{selectedEvent.message}</p>
            </div>

            {selectedEvent.raw_log && (
              <div style={{ marginTop: '16px' }}>
                <span className="label" style={{ fontSize: '0.8rem', color: 'var(--text-muted)', fontWeight: 500 }}>Raw Log</span>
                <pre className="detail-raw-log">{selectedEvent.raw_log}</pre>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
