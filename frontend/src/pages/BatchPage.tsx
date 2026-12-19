import { useEffect, useRef, useState } from "react";
import {
  api,
  ApiError,
  BatchEvent,
  clearanceAllows,
  SENSITIVITIES,
  Sensitivity,
  User,
} from "../api";
import { AI_NOTE_LABELS, VERDICT_LABELS } from "./EmailPage";

const EVENT_TYPES = ["batch_queued", "batch_started", "file_started", "file_result", "batch_done"];

export default function BatchPage({ user }: { user: User }) {
  const [files, setFiles] = useState<File[]>([]);
  const [sens, setSens] = useState<Sensitivity>("internal");
  const [useAI, setUseAI] = useState(true);
  const [events, setEvents] = useState<BatchEvent[]>([]);
  const [batchId, setBatchId] = useState("");
  const [total, setTotal] = useState(0);
  const [done, setDone] = useState(false);
  const [aiNote, setAiNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [streamError, setStreamError] = useState("");
  const esRef = useRef<EventSource | null>(null);

  useEffect(() => () => esRef.current?.close(), []);

  function merge(incoming: BatchEvent[]) {
    setEvents((prev) => {
      const bySeq = new Map(prev.map((e) => [e.seq, e]));
      for (const e of incoming) bySeq.set(e.seq, e);
      return [...bySeq.values()].sort((a, b) => a.seq - b.seq);
    });
    if (incoming.some((e) => e.type === "batch_done")) setDone(true);
  }

  async function fallbackResults(id: string) {
    try {
      const r = await api.batchResults(id);
      merge(r.events ?? []);
      setTotal(r.total);
      if (r.done) setDone(true);
      return r.done;
    } catch (e) {
      setStreamError(e instanceof ApiError ? e.message : "تعذّر جلب النتائج");
      return false;
    }
  }

  async function submit() {
    if (!files.length) return;
    if (files.length > 20) {
      setError("الحد الأقصى 20 ملفًا في الدفعة");
      return;
    }
    setBusy(true);
    setError("");
    setStreamError("");
    setEvents([]);
    setDone(false);
    esRef.current?.close();
    try {
      const r = await api.submitBatch(files, sens, useAI);
      setBatchId(r.batch_id);
      setTotal(r.total);
      setAiNote(r.ai_note ?? "");
      const es = new EventSource(r.events_url);
      esRef.current = es;
      for (const t of EVENT_TYPES) {
        es.addEventListener(t, (ev) => {
          try {
            const data = JSON.parse((ev as MessageEvent).data) as BatchEvent;
            merge([data]);
            if (data.type === "batch_done") es.close();
          } catch {
            /* ignore malformed frame */
          }
        });
      }
      es.onerror = () => {
        // Stream dropped (or finished): fall back to the results endpoint.
        es.close();
        void fallbackResults(r.batch_id).then((isDone) => {
          if (!isDone) {
            setStreamError("انقطع البث المباشر؛ اضغط «حدّث النتائج» لجلب آخر حالة.");
          }
        });
      };
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "حدث خطأ غير متوقع");
    } finally {
      setBusy(false);
    }
  }

  const results = events.filter((e) => e.type === "file_result");
  const doneCount = results.length;
  const counts = [...events].reverse().find((e) => e.counts)?.counts;

  return (
    <div className="card">
      <h2>تحليل دفعة بريد (.eml)</h2>
      <p className="small">حتى 20 ملفًا. النتائج تصل مباشرة عبر SSE، والدفعة مربوطة بحسابك.</p>
      <div className="inline">
        <div>
          <label htmlFor="batch-sens">حساسية الدفعة</label>
          <select
            id="batch-sens"
            value={sens}
            onChange={(e) => setSens(e.target.value as Sensitivity)}
          >
            {SENSITIVITIES.filter((s) => clearanceAllows(user.clearance, s)).map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="batch-files">ملفات .eml</label>
          <input
            id="batch-files"
            type="file"
            accept=".eml"
            multiple
            onChange={(e) => setFiles([...(e.target.files ?? [])])}
          />
        </div>
      </div>
      {files.length > 0 && <p className="small">اخترت {files.length} ملفًا</p>}
      <div className="checkrow">
        <input
          id="batch-ai"
          type="checkbox"
          checked={useAI}
          onChange={(e) => setUseAI(e.target.checked)}
        />
        <label htmlFor="batch-ai" style={{ margin: 0 }}>
          اسمح بإرسال المحتوى إلى الذكاء الاصطناعي (عند سماح ABAC)
        </label>
      </div>
      <p>
        <button onClick={() => void submit()} disabled={busy || !files.length}>
          {busy ? "جارٍ الإرسال…" : "أرسل الدفعة"}
        </button>{" "}
        {batchId && (
          <button className="ghost" onClick={() => void fallbackResults(batchId)}>
            حدّث النتائج
          </button>
        )}
      </p>
      {error && (
        <div className="error" role="alert">
          {error}
        </div>
      )}
      {aiNote && <div className="notice">{AI_NOTE_LABELS[aiNote] ?? aiNote}</div>}
      {streamError && <div className="notice">{streamError}</div>}
      {batchId && (
        <div>
          <p className="small">
            الدفعة <span className="mono">{batchId}</span>: اكتمل {doneCount} من {total}
            {counts ? ` (ناجح ${counts.done}، أخطاء ${counts.errored})` : ""}
            {done ? " — انتهت" : " — قيد المعالجة…"}
          </p>
          <div className="progress" aria-hidden>
            <div style={{ width: total ? `${(doneCount / total) * 100}%` : "0%" }} />
          </div>
          <table>
            <thead>
              <tr>
                <th>الملف</th>
                <th>الحكم</th>
                <th>الدرجة</th>
                <th>المرسل / الموضوع</th>
                <th>الأسباب</th>
              </tr>
            </thead>
            <tbody>
              {results.map((e) => (
                <tr key={e.seq} data-testid="batch-row">
                  <td className="mono">{e.filename}</td>
                  <td>
                    {e.error ? (
                      <span className="badge phishing">خطأ: {e.error}</span>
                    ) : e.verdict ? (
                      <span className={`badge ${e.verdict.label}`}>
                        {VERDICT_LABELS[e.verdict.label] ?? e.verdict.label}
                      </span>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td>{e.verdict ? e.verdict.score.toFixed(2) : "—"}</td>
                  <td>
                    {e.summary ? (
                      <>
                        <span className="mono">{e.summary.from}</span>
                        <br />
                        {e.summary.subject}
                        <br />
                        <span className="small">
                          روابط {e.summary.linkCount}، عدم تطابق {e.summary.linkMismatches}،
                          مرفقات {e.summary.attachments}
                        </span>
                      </>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td>
                    <ul className="reasons">
                      {(e.verdict?.reasons ?? []).map((r, i) => (
                        <li key={i}>{r}</li>
                      ))}
                    </ul>
                    {e.verdict && <span className="small mono">{e.verdict.source}</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {done && (
            <p className="okbox">
              اكتملت الدفعة: {doneCount} نتيجة من {total}.
            </p>
          )}
        </div>
      )}
    </div>
  );
}
