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
  const fileInputRef = useRef<HTMLInputElement | null>(null);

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
      setStreamError(e instanceof ApiError ? e.message : "Could not fetch results.");
      return false;
    }
  }

  async function submit() {
    if (!files.length) return;
    if (files.length > 20) {
      setError("Maximum of 20 files per batch.");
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
            setStreamError("Live stream disconnected; click \"Refresh results\" to fetch the latest status.");
          }
        });
      };
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "An unexpected error occurred.");
    } finally {
      setBusy(false);
    }
  }

  const results = events.filter((e) => e.type === "file_result");
  const doneCount = results.length;
  const counts = [...events].reverse().find((e) => e.counts)?.counts;

  return (
    <div className="card">
      <h2>Batch email analysis (.eml)</h2>
      <p className="small">Up to 20 files. Results stream live via SSE, and the batch is bound to your account.</p>
      <div className="inline">
        <div>
          <label htmlFor="batch-sens">Batch sensitivity</label>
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
          <label htmlFor="batch-files">.eml files</label>
          <div className="file-picker">
            <input
              ref={fileInputRef}
              id="batch-files"
              type="file"
              accept=".eml"
              multiple
              className="sr-only"
              onChange={(e) => setFiles([...(e.target.files ?? [])])}
            />
            <button
              type="button"
              className="ghost"
              onClick={() => fileInputRef.current?.click()}
            >
              Choose files
            </button>
            <span className="small">
              {files.length > 0 ? `${files.length} file(s) selected` : "No file chosen"}
            </span>
          </div>
        </div>
      </div>
      {files.length > 0 && <p className="small">Selected {files.length} file(s)</p>}
      <div className="checkrow">
        <input
          id="batch-ai"
          type="checkbox"
          checked={useAI}
          onChange={(e) => setUseAI(e.target.checked)}
        />
        <label htmlFor="batch-ai" style={{ margin: 0 }}>
          Allow sending content to AI (when permitted by ABAC)
        </label>
      </div>
      <p>
        <button onClick={() => void submit()} disabled={busy || !files.length}>
          {busy ? "Submitting…" : "Submit batch"}
        </button>{" "}
        {batchId && (
          <button className="ghost" onClick={() => void fallbackResults(batchId)}>
            Refresh results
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
            Batch <span className="mono">{batchId}</span>: completed {doneCount} of {total}
            {counts ? ` (succeeded ${counts.done}, errors ${counts.errored})` : ""}
            {done ? " — completed" : " — processing…"}
          </p>
          <div className="progress" aria-hidden>
            <div style={{ width: total ? `${(doneCount / total) * 100}%` : "0%" }} />
          </div>
          <table>
            <thead>
              <tr>
                <th>File</th>
                <th>Verdict</th>
                <th>Score</th>
                <th>Sender / Subject</th>
                <th>Reasons</th>
              </tr>
            </thead>
            <tbody>
              {results.map((e) => (
                <tr key={e.seq} data-testid="batch-row">
                  <td className="mono">{e.filename}</td>
                  <td>
                    {e.error ? (
                      <span className="badge phishing">Error: {e.error}</span>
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
                          Links {e.summary.linkCount}, mismatches {e.summary.linkMismatches},
                          attachments {e.summary.attachments}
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
              Batch completed: {doneCount} result(s) of {total}.
            </p>
          )}
        </div>
      )}
    </div>
  );
}
