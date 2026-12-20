import { useCallback, useEffect, useState } from "react";
import { api, ApiError, AuditEvent } from "../api";

export default function AuditPage() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [limit, setLimit] = useState(100);
  const [error, setError] = useState("");
  const [forbidden, setForbidden] = useState(false);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async (n: number) => {
    setBusy(true);
    setError("");
    setForbidden(false);
    try {
      setEvents(await api.audit(n));
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) {
        setForbidden(true);
      } else {
        setError(e instanceof ApiError ? e.message : "An unexpected error occurred.");
      }
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void load(limit);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <div className="card">
      <h2>Audit log (ABAC)</h2>
      <p className="small">Allow and deny decisions only — no email content or log lines.</p>
      <div className="inline">
        <div>
          <label htmlFor="audit-limit">Event count</label>
          <select
            id="audit-limit"
            value={limit}
            onChange={(e) => setLimit(Number(e.target.value))}
          >
            {[50, 100, 200, 500].map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
        </div>
        <div>
          <button onClick={() => void load(limit)} disabled={busy}>
            {busy ? "Loading…" : "Refresh"}
          </button>
        </div>
      </div>
      {forbidden && (
        <div className="error" role="alert">
          You do not have permission to read the audit log (auditor or admin role required).
        </div>
      )}
      {error && (
        <div className="error" role="alert">
          {error}
        </div>
      )}
      {!forbidden && (
        <table>
          <thead>
            <tr>
              <th>Time</th>
              <th>Subject</th>
              <th>Action</th>
              <th>Resource</th>
              <th>Decision</th>
              <th>Reason / Policies</th>
            </tr>
          </thead>
          <tbody>
            {events.map((e, i) => (
              <tr key={i}>
                <td className="mono">{new Date(e.time).toLocaleString()}</td>
                <td className="mono">{e.subject}</td>
                <td className="mono">{e.action}</td>
                <td className="mono">
                  {e.resource_type}/{e.resource_id}
                </td>
                <td>
                  <span className={`badge ${e.allowed ? "allow" : "deny"}`}>
                    {e.allowed ? "Allow" : "Deny"}
                  </span>
                </td>
                <td className="mono">
                  {e.reason}
                  {e.permits?.length ? ` permit:${e.permits.join(",")}` : ""}
                  {e.forbids?.length ? ` forbid:${e.forbids.join(",")}` : ""}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {!forbidden && !busy && events.length === 0 && <p className="small">No events yet.</p>}
    </div>
  );
}
