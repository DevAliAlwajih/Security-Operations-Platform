import { useCallback, useEffect, useRef, useState } from "react";
import {
  api,
  ApiError,
  AskResponse,
  clearanceAllows,
  DatasetSummary,
  LoadResponse,
  Plan,
  PlanStep,
  Quota,
  ResultDTO,
  SENSITIVITIES,
  Sensitivity,
  User,
} from "../api";

function errText(e: unknown): string {
  return e instanceof ApiError ? e.message : "An unexpected error occurred.";
}

function describeStep(s: PlanStep): string {
  const conds = (s.conds ?? [])
    .map((c) => `${c.field} ${c.op} ${c.values ? `[${c.values.join(", ")}]` : c.value ?? ""}`)
    .join(" AND ");
  switch (s.op) {
    case "filter":
      return `Filter: ${conds}`;
    case "group_count":
      return `Group by ${s.group_by ?? ""} and count`;
    case "threshold":
      return `Keep groups with count ≥ ${s.min ?? 0}${s.max ? ` and ≤ ${s.max}` : ""}`;
    case "sequence": {
      const f = (s.first?.conds ?? []).map((c) => `${c.field} ${c.op} ${c.value ?? ""}`).join(" AND ");
      const t = (s.then?.conds ?? []).map((c) => `${c.field} ${c.op} ${c.value ?? ""}`).join(" AND ");
      return `Sequence per ${s.key ?? ""}: ${s.first?.min_count ?? 0}+ of [${f}] then [${t}] within ${s.within_minutes ?? 0} minutes`;
    }
    case "sort_limit":
      return `Sort by ${s.sort_by ?? "count"} ${s.desc ? "descending" : "ascending"}, limit ${s.limit ?? 0}`;
    default:
      return s.op;
  }
}

export default function LogsPage({ user }: { user: User }) {
  const [datasets, setDatasets] = useState<DatasetSummary[]>([]);
  const [selected, setSelected] = useState<string>("");
  const [sens, setSens] = useState<Sensitivity>("internal");
  const [loadInfo, setLoadInfo] = useState<LoadResponse | null>(null);
  const [question, setQuestion] = useState("");
  const [plan, setPlan] = useState<Plan | null>(null);
  const [result, setResult] = useState<ResultDTO | null>(null);
  const [askMeta, setAskMeta] = useState<AskResponse | null>(null);
  const [quota, setQuota] = useState<Quota | null>(null);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");
  const [rawRows, setRawRows] = useState<Record<string, { line: number; raw: string }[]>>({});
  const [fileName, setFileName] = useState("");
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const gen = useRef(0);
  const canUpload = user.role === "analyst" || user.role === "admin";

  const refresh = useCallback(async () => {
    try {
      const [ds, q] = await Promise.all([api.listDatasets(), api.quota()]);
      setDatasets(ds);
      setQuota(q);
      if (ds.length && !selected) setSelected(ds[0].id);
    } catch (e) {
      setError(errText(e));
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  async function onUpload(file: File) {
    const g = ++gen.current;
    setBusy("upload");
    setError("");
    try {
      const info = await api.uploadDataset(file, sens);
      if (g !== gen.current) return;
      setLoadInfo(info);
      setSelected(info.dataset_id);
      setPlan(null);
      setResult(null);
      setAskMeta(null);
      await refresh();
    } catch (e) {
      if (g === gen.current) setError(errText(e));
    } finally {
      if (g === gen.current) setBusy("");
    }
  }

  async function onAsk() {
    if (!selected || !question.trim()) return;
    const g = ++gen.current;
    setBusy("ask");
    setError("");
    try {
      const r = await api.ask(selected, question.trim());
      if (g !== gen.current) return; // stale response: a newer action superseded it
      setAskMeta(r);
      setPlan(r.plan);
      setResult(r.result);
      setRawRows({});
      void api.quota().then(setQuota).catch(() => {});
    } catch (e) {
      if (g === gen.current) setError(errText(e));
    } finally {
      if (g === gen.current) setBusy("");
    }
  }

  async function onExecute() {
    if (!selected || !plan) return;
    const g = ++gen.current;
    setBusy("execute");
    setError("");
    try {
      const r = await api.execute(selected, plan);
      if (g !== gen.current) return;
      setPlan(r.plan);
      setResult(r.result);
      setRawRows({});
    } catch (e) {
      if (g === gen.current) setError(errText(e));
    } finally {
      if (g === gen.current) setBusy("");
    }
  }

  async function showRows(key: string, lines: number[]) {
    if (!selected) return;
    setError("");
    try {
      const rows = await api.rows(selected, lines.slice(0, 200));
      setRawRows((m) => ({ ...m, [key]: rows }));
    } catch (e) {
      setError(errText(e));
    }
  }

  function editStep(i: number, patch: Partial<PlanStep>) {
    setPlan((p) =>
      p ? { ...p, steps: p.steps.map((s, j) => (j === i ? { ...s, ...patch } : s)) } : p,
    );
  }
  function editCond(i: number, ci: number, value: string) {
    setPlan((p) => {
      if (!p) return p;
      const steps = p.steps.map((s, j) => {
        if (j !== i || !s.conds) return s;
        return { ...s, conds: s.conds.map((c, k) => (k === ci ? { ...c, value } : c)) };
      });
      return { ...p, steps };
    });
  }

  const sourceLabel = (s: string) =>
    s.startsWith("ai:") ? `AI (${s.slice(3)})` : s === "cache" ? "Cache" : "Local (offline)";

  return (
    <div>
      <div className="card">
        <h2>Log investigation (LogSentinel)</h2>
        <p className="small">
          Raw log lines never leave the server; only the sanitized question reaches the provider when permitted by ABAC.
        </p>
        {quota && (
          <p className="small" data-testid="quota">
            Your quota: {quota.you.calls}/{quota.you.max_calls} calls, {quota.you.tokens}/
            {quota.you.max_tokens} tokens — Global: {quota.global.calls}/{quota.global.max_calls}
          </p>
        )}
        {canUpload ? (
          <div className="inline">
            <div>
              <label htmlFor="sens">Dataset sensitivity</label>
              <select
                id="sens"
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
              <label htmlFor="logfile">Log file (JSONL/CSV)</label>
              <div className="file-picker">
                <input
                  ref={fileInputRef}
                  id="logfile"
                  type="file"
                  className="sr-only"
                  disabled={busy === "upload"}
                  onChange={(e) => {
                    const f = e.target.files?.[0];
                    if (f) {
                      setFileName(f.name);
                      void onUpload(f);
                    }
                    e.target.value = "";
                  }}
                />
                <button
                  type="button"
                  className="ghost"
                  disabled={busy === "upload"}
                  onClick={() => fileInputRef.current?.click()}
                >
                  Choose file
                </button>
                <span className="small">{fileName || "No file chosen"}</span>
              </div>
            </div>
          </div>
        ) : (
          <p className="notice">Your role ({user.role}) does not allow uploading log datasets.</p>
        )}
        {loadInfo && (
          <div className="okbox">
            Dataset uploaded: {loadInfo.lines} lines, {loadInfo.records} valid records,{" "}
            {loadInfo.malformed} malformed, {loadInfo.blank} blank
            {Object.entries(loadInfo.malformed_by_reason ?? {}).map(([k, v]) => (
              <span key={k}>
                {" "}
                — <span className="mono">{k}</span>: {v}
              </span>
            ))}
            {loadInfo.truncated && <span> (truncated: {loadInfo.truncated_why})</span>}
          </div>
        )}
        <label htmlFor="dataset">My datasets</label>
        <select id="dataset" value={selected} onChange={(e) => setSelected(e.target.value)}>
          <option value="">— Select a dataset —</option>
          {datasets.map((d) => (
            <option key={d.id} value={d.id}>
              {d.name || d.id} — {d.sensitivity} — {d.records} records, {d.malformed} malformed
            </option>
          ))}
        </select>
      </div>

      <div className="card">
        <h2>Ask in natural language</h2>
        <label htmlFor="question">Question</label>
        <textarea
          id="question"
          rows={2}
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Which IPs had 5+ failed logins and then hit an admin endpoint within 10 minutes?"
        />
        <p>
          <button onClick={() => void onAsk()} disabled={!selected || busy !== ""}>
            {busy === "ask" ? "Running…" : "Ask"}
          </button>
        </p>
        {askMeta && (
          <p className="small">
            Source: <span className="badge">{sourceLabel(askMeta.source)}</span>{" "}
            {askMeta.degraded && <span className="badge inconclusive">Degraded mode</span>}{" "}
            {!askMeta.ai_allowed && <span className="badge">ABAC blocked AI</span>}{" "}
            {askMeta.elapsed_ms}ms
            {askMeta.sanitized && (
              <>
                {" "}
                — Sanitized question: <span className="mono">{askMeta.sanitized}</span>
              </>
            )}
          </p>
        )}
        {askMeta?.notes?.length ? (
          <ul className="reasons">
            {askMeta.notes.map((n, i) => (
              <li key={i}>{n}</li>
            ))}
          </ul>
        ) : null}
      </div>

      {plan && (
        <div className="card">
          <h2>Execution plan (inspectable and editable)</h2>
          {plan.steps.map((s, i) => (
            <div className="step" key={i} data-testid={`step-${i}`}>
              <div className="head">
                <strong>
                  {i + 1}. <span className="mono">{s.op}</span>
                </strong>
                {result?.trace?.[i] && (
                  <span className="small">
                    {result.trace[i].in} → {result.trace[i].out} ({result.trace[i].kind})
                  </span>
                )}
              </div>
              <div>{describeStep(s)}</div>
              {(s.conds ?? []).map((c, ci) => (
                <div className="inline" key={ci}>
                  <div>
                    <label htmlFor={`cond-${i}-${ci}`}>
                      Value for <span className="mono">{c.field} {c.op}</span>
                    </label>
                    <input
                      id={`cond-${i}-${ci}`}
                      value={c.value ?? (c.values ?? []).join(",")}
                      onChange={(e) => editCond(i, ci, e.target.value)}
                    />
                  </div>
                </div>
              ))}
              {s.op === "threshold" && (
                <div className="inline">
                  <div>
                    <label htmlFor={`min-${i}`}>Minimum (min)</label>
                    <input
                      id={`min-${i}`}
                      type="number"
                      value={s.min ?? 0}
                      onChange={(e) => editStep(i, { min: Number(e.target.value) })}
                    />
                  </div>
                </div>
              )}
              {s.op === "sequence" && (
                <div className="inline">
                  <div>
                    <label htmlFor={`within-${i}`}>Within (minutes)</label>
                    <input
                      id={`within-${i}`}
                      type="number"
                      value={s.within_minutes ?? 0}
                      onChange={(e) => editStep(i, { within_minutes: Number(e.target.value) })}
                    />
                  </div>
                  <div>
                    <label htmlFor={`mincount-${i}`}>Minimum first-stage count</label>
                    <input
                      id={`mincount-${i}`}
                      type="number"
                      value={s.first?.min_count ?? 0}
                      onChange={(e) =>
                        editStep(i, {
                          first: { conds: s.first?.conds ?? [], min_count: Number(e.target.value) },
                        })
                      }
                    />
                  </div>
                </div>
              )}
              {s.op === "sort_limit" && (
                <div className="inline">
                  <div>
                    <label htmlFor={`limit-${i}`}>Limit</label>
                    <input
                      id={`limit-${i}`}
                      type="number"
                      value={s.limit ?? 0}
                      onChange={(e) => editStep(i, { limit: Number(e.target.value) })}
                    />
                  </div>
                </div>
              )}
            </div>
          ))}
          <p>
            <button onClick={() => void onExecute()} disabled={!selected || busy !== ""}>
              {busy === "execute" ? "Running…" : "Re-run without AI"}
            </button>
          </p>
        </div>
      )}

      {result && (
        <div className="card">
          <h2>Result</h2>
          <p className="small">
            Kind: <span className="mono">{result.kind}</span> — Total: {result.total} —{" "}
            {result.elapsed_ms}ms{result.truncated ? " — truncated for display" : ""}
          </p>
          {result.kind === "groups" ? (
            <table>
              <thead>
                <tr>
                  <th>Key</th>
                  <th>Count</th>
                  <th>Lines</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {(result.groups ?? []).map((g) => (
                  <tr key={g.key}>
                    <td className="mono">{g.key}</td>
                    <td>{g.count}</td>
                    <td>
                      {g.lines_total} line(s){g.detail ? ` — ${g.detail}` : ""}
                    </td>
                    <td>
                      <button className="ghost" onClick={() => void showRows(g.key, g.lines)}>
                        Show raw lines
                      </button>
                      {(rawRows[g.key] ?? []).map((r) => (
                        <div className="rawline" key={r.line}>
                          {r.line}: {r.raw}
                        </div>
                      ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <div>
              <p>{result.lines_total} matching line(s)</p>
              <button className="ghost" onClick={() => void showRows("__rows", result.lines ?? [])}>
                Show raw lines
              </button>
              {(rawRows["__rows"] ?? []).map((r) => (
                <div className="rawline" key={r.line}>
                  {r.line}: {r.raw}
                </div>
              ))}
            </div>
          )}
        </div>
      )}
      {error && <div className="error" role="alert">{error}</div>}
    </div>
  );
}
