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
        setError(e instanceof ApiError ? e.message : "حدث خطأ غير متوقع");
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
      <h2>سجل التدقيق (ABAC)</h2>
      <p className="small">قرارات السماح والرفض فقط — بلا محتوى بريد أو سطور سجلات.</p>
      <div className="inline">
        <div>
          <label htmlFor="audit-limit">عدد الأحداث</label>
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
            {busy ? "جارٍ التحميل…" : "حدّث"}
          </button>
        </div>
      </div>
      {forbidden && (
        <div className="error" role="alert">
          ليست لديك صلاحية قراءة سجل التدقيق (يلزم دور auditor أو admin).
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
              <th>الوقت</th>
              <th>الفاعل</th>
              <th>الفعل</th>
              <th>المورد</th>
              <th>القرار</th>
              <th>السبب / السياسات</th>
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
                    {e.allowed ? "سماح" : "رفض"}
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
      {!forbidden && !busy && events.length === 0 && <p className="small">لا أحداث بعد.</p>}
    </div>
  );
}
