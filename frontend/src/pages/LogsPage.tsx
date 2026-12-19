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
  return e instanceof ApiError ? e.message : "حدث خطأ غير متوقع";
}

function describeStep(s: PlanStep): string {
  const conds = (s.conds ?? [])
    .map((c) => `${c.field} ${c.op} ${c.values ? `[${c.values.join(", ")}]` : c.value ?? ""}`)
    .join(" AND ");
  switch (s.op) {
    case "filter":
      return `تصفية: ${conds}`;
    case "group_count":
      return `تجميع حسب ${s.group_by ?? ""} والعدّ`;
    case "threshold":
      return `إبقاء المجموعات بعدد ≥ ${s.min ?? 0}${s.max ? ` و≤ ${s.max}` : ""}`;
    case "sequence": {
      const f = (s.first?.conds ?? []).map((c) => `${c.field} ${c.op} ${c.value ?? ""}`).join(" AND ");
      const t = (s.then?.conds ?? []).map((c) => `${c.field} ${c.op} ${c.value ?? ""}`).join(" AND ");
      return `تسلسل لكل ${s.key ?? ""}: ‏${s.first?.min_count ?? 0}+ من [${f}] ثم [${t}] خلال ${s.within_minutes ?? 0} دقيقة`;
    }
    case "sort_limit":
      return `فرز حسب ${s.sort_by ?? "count"} ${s.desc ? "تنازلي" : "تصاعدي"}، حد ${s.limit ?? 0}`;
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
    s.startsWith("ai:") ? `ذكاء اصطناعي (${s.slice(3)})` : s === "cache" ? "ذاكرة مؤقتة" : "محلي (offline)";

  return (
    <div>
      <div className="card">
        <h2>تحقيق السجلات (LogSentinel)</h2>
        <p className="small">
          لا تغادر السطور الخام الخادم أبدًا؛ يصل المزوّدَ السؤالُ المقنّع فقط عند سماح ABAC.
        </p>
        {quota && (
          <p className="small" data-testid="quota">
            حصتك: {quota.you.calls}/{quota.you.max_calls} مكالمة، {quota.you.tokens}/
            {quota.you.max_tokens} token — الإجمالي: {quota.global.calls}/{quota.global.max_calls}
          </p>
        )}
        {canUpload ? (
          <div className="inline">
            <div>
              <label htmlFor="sens">حساسية المجموعة</label>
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
              <label htmlFor="logfile">ملف سجلات (JSONL/CSV)</label>
              <input
                id="logfile"
                type="file"
                disabled={busy === "upload"}
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  if (f) void onUpload(f);
                  e.target.value = "";
                }}
              />
            </div>
          </div>
        ) : (
          <p className="notice">دورك ({user.role}) لا يسمح برفع مجموعات سجلات.</p>
        )}
        {loadInfo && (
          <div className="okbox">
            رُفعت المجموعة: {loadInfo.lines} سطرًا، {loadInfo.records} سجلًا صالحًا،{" "}
            {loadInfo.malformed} مشوّهًا، {loadInfo.blank} فارغًا
            {Object.entries(loadInfo.malformed_by_reason ?? {}).map(([k, v]) => (
              <span key={k}>
                {" "}
                — <span className="mono">{k}</span>: {v}
              </span>
            ))}
            {loadInfo.truncated && <span> (اقتُطع: {loadInfo.truncated_why})</span>}
          </div>
        )}
        <label htmlFor="dataset">مجموعاتي</label>
        <select id="dataset" value={selected} onChange={(e) => setSelected(e.target.value)}>
          <option value="">— اختر مجموعة —</option>
          {datasets.map((d) => (
            <option key={d.id} value={d.id}>
              {d.name || d.id} — {d.sensitivity} — {d.records} سجلًا، {d.malformed} مشوّهًا
            </option>
          ))}
        </select>
      </div>

      <div className="card">
        <h2>اسأل بلغة طبيعية</h2>
        <label htmlFor="question">السؤال</label>
        <textarea
          id="question"
          rows={2}
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          placeholder="Which IPs had 5+ failed logins and then hit an admin endpoint within 10 minutes?"
        />
        <p>
          <button onClick={() => void onAsk()} disabled={!selected || busy !== ""}>
            {busy === "ask" ? "جارٍ التنفيذ…" : "اسأل"}
          </button>
        </p>
        {askMeta && (
          <p className="small">
            المصدر: <span className="badge">{sourceLabel(askMeta.source)}</span>{" "}
            {askMeta.degraded && <span className="badge inconclusive">وضع متدهور</span>}{" "}
            {!askMeta.ai_allowed && <span className="badge">ABAC منع الإرسال للذكاء</span>}{" "}
            {askMeta.elapsed_ms}ms
            {askMeta.sanitized && (
              <>
                {" "}
                — السؤال المقنّع: <span className="mono">{askMeta.sanitized}</span>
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
          <h2>خطة التنفيذ (قابلة للفحص والتعديل)</h2>
          {plan.steps.map((s, i) => (
            <div className="step" key={i} data-testid={`step-${i}`}>
              <div className="head">
                <strong>
                  {i + 1}. <span className="mono">{s.op}</span>
                </strong>
                {result?.trace?.[i] && (
                  <span className="small">
                    {result.trace[i].in} ← {result.trace[i].out} ({result.trace[i].kind})
                  </span>
                )}
              </div>
              <div>{describeStep(s)}</div>
              {(s.conds ?? []).map((c, ci) => (
                <div className="inline" key={ci}>
                  <div>
                    <label htmlFor={`cond-${i}-${ci}`}>
                      قيمة <span className="mono">{c.field} {c.op}</span>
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
                    <label htmlFor={`min-${i}`}>الحد الأدنى min</label>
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
                    <label htmlFor={`within-${i}`}>خلال (دقائق)</label>
                    <input
                      id={`within-${i}`}
                      type="number"
                      value={s.within_minutes ?? 0}
                      onChange={(e) => editStep(i, { within_minutes: Number(e.target.value) })}
                    />
                  </div>
                  <div>
                    <label htmlFor={`mincount-${i}`}>عدد المرحلة الأولى على الأقل</label>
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
                    <label htmlFor={`limit-${i}`}>الحد limit</label>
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
              {busy === "execute" ? "جارٍ التنفيذ…" : "أعد التنفيذ بدون ذكاء اصطناعي"}
            </button>
          </p>
        </div>
      )}

      {result && (
        <div className="card">
          <h2>النتيجة</h2>
          <p className="small">
            النوع: <span className="mono">{result.kind}</span> — المجموع: {result.total} —{" "}
            {result.elapsed_ms}ms{result.truncated ? " — مقتطعة للعرض" : ""}
          </p>
          {result.kind === "groups" ? (
            <table>
              <thead>
                <tr>
                  <th>المفتاح</th>
                  <th>العدد</th>
                  <th>السطور</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {(result.groups ?? []).map((g) => (
                  <tr key={g.key}>
                    <td className="mono">{g.key}</td>
                    <td>{g.count}</td>
                    <td>
                      {g.lines_total} سطرًا{g.detail ? ` — ${g.detail}` : ""}
                    </td>
                    <td>
                      <button className="ghost" onClick={() => void showRows(g.key, g.lines)}>
                        اعرض السطور الخام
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
              <p>{result.lines_total} سطرًا مطابقًا</p>
              <button className="ghost" onClick={() => void showRows("__rows", result.lines ?? [])}>
                اعرض السطور الخام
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
