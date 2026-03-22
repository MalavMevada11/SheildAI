import { useState, useEffect } from 'react';
import { useSearchParams, useNavigate } from 'react-router-dom';
import { pivotEvents } from '../api';
import { Search, Globe, ExternalLink } from 'lucide-react';
import {
  AreaChart, Area, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer,
} from 'recharts';

const formatDate = (ts) => {
  try {
    return new Date(ts).toLocaleString([], {
      month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit'
    });
  } catch { return ts; }
};

export default function Investigation() {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();
  const [pivotType, setPivotType] = useState(searchParams.get('type') || 'ip');
  const [pivotValue, setPivotValue] = useState(searchParams.get('value') || '');
  const [timeRange, setTimeRange] = useState('7d');
  const [results, setResults] = useState(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    const type = searchParams.get('type');
    const value = searchParams.get('value');
    if (type && value) {
      setPivotType(type);
      setPivotValue(value);
      doSearch(type, value);
    }
  }, [searchParams]);

  const doSearch = async (type, value) => {
    if (!(value || pivotValue).trim()) return;
    setLoading(true);
    try {
      const res = await pivotEvents({
        type: type || pivotType,
        value: value || pivotValue,
        range: timeRange,
      });
      setResults(res.data);
    } catch (err) {
      console.error('Pivot error:', err);
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (e) => {
    e.preventDefault();
    navigate(`/investigation?type=${pivotType}&value=${pivotValue}`);
    doSearch();
  };

  const pivotTo = (type, value) => {
    navigate(`/investigation?type=${type}&value=${value}`);
  };

  const buildTimeline = () => {
    if (!results?.events) return [];
    const buckets = {};
    results.events.forEach(e => {
      const d = new Date(e.timestamp);
      const key = `${d.getMonth()+1}/${d.getDate()} ${d.getHours()}:00`;
      buckets[key] = (buckets[key] || 0) + 1;
    });
    return Object.entries(buckets)
      .map(([time, count]) => ({ time, count }))
      .slice(-24);
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h2>Forensic Investigation</h2>
          <p>Pivot between related events by IP, user, or hostname</p>
        </div>
      </div>

      <form className="search-box" onSubmit={handleSubmit}>
        <select className="filter-select" value={pivotType}
          onChange={e => setPivotType(e.target.value)} style={{ minWidth: 140 }}>
          <option value="ip">IP Address</option>
          <option value="user">Username</option>
          <option value="host">Hostname</option>
        </select>
        <input
          placeholder={`Enter ${pivotType === 'ip' ? 'IP address' : pivotType === 'user' ? 'username' : 'hostname'}...`}
          value={pivotValue}
          onChange={e => setPivotValue(e.target.value)}
        />
        <select className="filter-select" value={timeRange}
          onChange={e => setTimeRange(e.target.value)} style={{ minWidth: 140 }}>
          <option value="1h">Last Hour</option>
          <option value="24h">Last 24h</option>
          <option value="7d">Last 7 Days</option>
          <option value="30d">Last 30 Days</option>
        </select>
        <button type="submit" className="btn btn-primary">
          <Search size={16} /> Investigate
        </button>
      </form>

      {loading && <div className="loading-container"><div className="spinner" /></div>}

      {results && !loading && (
        <>
          <div className="pivot-summary">
            {[
              ['Total Events', results.summary?.total_events || 0],
              ['Critical', results.summary?.severities?.critical || 0],
              ['High', results.summary?.severities?.high || 0],
              ['Event Types', Object.keys(results.summary?.event_types || {}).length],
              ['Unique IPs', results.summary?.unique_source_ips?.length || 0],
            ].map(([label, value], i) => (
              <div className="pivot-summary-card" key={i}>
                <div className="pivot-value">{value}</div>
                <div className="pivot-label">{label}</div>
              </div>
            ))}
          </div>

          <div className="card" style={{ marginBottom: 'var(--space-lg)' }}>
            <div className="card-header">
              <span className="card-title">Activity Timeline</span>
            </div>
            <ResponsiveContainer width="100%" height={200}>
              <AreaChart data={buildTimeline()}>
                <defs>
                  <linearGradient id="gradInv" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#06b6d4" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e2740" />
                <XAxis dataKey="time" stroke="#64748b" fontSize={10} />
                <YAxis stroke="#64748b" fontSize={11} />
                <Tooltip contentStyle={{
                  background: '#1a1f35', border: '1px solid #2a3352', borderRadius: '8px'
                }} />
                <Area type="monotone" dataKey="count" stroke="#06b6d4"
                  fill="url(#gradInv)" strokeWidth={2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>

          {results.summary?.unique_source_ips?.length > 0 && (
            <div className="card" style={{ marginBottom: 'var(--space-lg)' }}>
              <div className="card-header">
                <span className="card-title">Related IPs</span>
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 8 }}>
                {results.summary.unique_source_ips.map((ip, i) => (
                  <button key={i} className="btn btn-secondary btn-sm"
                    onClick={() => pivotTo('ip', ip)}
                    style={{ fontFamily: 'var(--font-mono)' }}>
                    <Globe size={12} /> {ip} <ExternalLink size={10} />
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="card" style={{ padding: 0 }}>
            <div className="card-header" style={{ padding: 'var(--space-md) var(--space-lg)' }}>
              <span className="card-title">
                Related Events ({results.events?.length || 0})
              </span>
            </div>
            <div className="data-table-container">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Time</th><th>Severity</th><th>Type</th>
                    <th>Source IP</th><th>Username</th><th>Message</th>
                  </tr>
                </thead>
                <tbody>
                  {(results.events || []).slice(0, 100).map(ev => (
                    <tr key={ev.id}>
                      <td className="timestamp-cell">{formatDate(ev.timestamp)}</td>
                      <td><span className={`severity-badge ${ev.severity}`}>{ev.severity}</span></td>
                      <td style={{ textTransform: 'uppercase', fontSize: '0.78rem',
                        fontWeight: 600, color: 'var(--text-secondary)' }}>
                        {ev.event_type}
                      </td>
                      <td className="ip-cell">
                        {ev.source_ip
                          ? <span style={{ cursor: 'pointer' }}
                              onClick={() => pivotTo('ip', ev.source_ip)}>{ev.source_ip}</span>
                          : '—'}
                      </td>
                      <td>{ev.username
                          ? <span style={{ cursor: 'pointer', color: 'var(--accent-purple)' }}
                              onClick={() => pivotTo('user', ev.username)}>{ev.username}</span>
                          : '—'}
                      </td>
                      <td className="message-cell">{ev.message}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {!results && !loading && (
        <div className="empty-state">
          <Search size={48} />
          <p>Enter an IP address, username, or hostname to begin investigation</p>
        </div>
      )}
    </div>
  );
}
