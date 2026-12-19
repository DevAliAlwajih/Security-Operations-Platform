import { useState } from "react";
import { api, ApiError, EmailResponse, User } from "../api";

export const VERDICT_LABELS: Record<string, string> = {
  phishing: "تصيّد (phishing)",
  suspicious: "مشبوه (suspicious)",
  inconclusive: "غير حاسم (inconclusive) — لا يُعدّ آمنًا",
  no_signs_found: "لا علامات تصيّد (no_signs_found)",
};

export const AI_NOTE_LABELS: Record<string, string> = {
  ai_not_permitted:
    "لم يُرسل البريد إلى الذكاء الاصطناعي: سياسة ABAC لم تسمح (يلزم ai_consent). النتيجة من الفحوص المحلية فقط.",
  ai_not_configured:
    "لا يوجد مزوّد ذكاء مهيأ على الخادم. النتيجة من الفحوص المحلية فقط.",
  ai_disabled_by_request: "أوقفتَ الذكاء الاصطناعي بنفسك. النتيجة من الفحوص المحلية فقط.",
};

export default function EmailPage({ user }: { user: User }) {
  const [text, setText] = useState("");
  const [lang, setLang] = useState("ar");
  const [useAI, setUseAI] = useState(true);
  const [res, setRes] = useState<EmailResponse | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function analyze() {
    setBusy(true);
    setError("");
    setRes(null);
    try {
      setRes(await api.analyzeEmail(text, lang, useAI));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "حدث خطأ غير متوقع");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <h2>تحليل بريد واحد</h2>
      <p className="small">
        الحساسية ثابتة <span className="mono">internal</span> في الخادم لهذا المسار.
        {!user.ai_consent &&
          " حسابك بلا ai_consent، لذا لن يغادر نص البريد الخادم وستكون النتيجة محلية فقط."}
      </p>
      <label htmlFor="email-text">نص البريد</label>
      <textarea
        id="email-text"
        rows={10}
        value={text}
        onChange={(e) => setText(e.target.value)}
        placeholder="الصق نص البريد هنا…"
      />
      <div className="inline">
        <div>
          <label htmlFor="email-lang">لغة الرد</label>
          <select id="email-lang" value={lang} onChange={(e) => setLang(e.target.value)}>
            <option value="ar">العربية</option>
            <option value="en">English</option>
          </select>
        </div>
      </div>
      <div className="checkrow">
        <input
          id="use-ai"
          type="checkbox"
          checked={useAI}
          onChange={(e) => setUseAI(e.target.checked)}
        />
        <label htmlFor="use-ai" style={{ margin: 0 }}>
          اسمح بإرسال النص إلى الذكاء الاصطناعي (عند سماح ABAC)
        </label>
      </div>
      <p>
        <button onClick={() => void analyze()} disabled={busy || !text.trim()}>
          {busy ? "جارٍ التحليل…" : "حلّل"}
        </button>
      </p>
      {error && (
        <div className="error" role="alert">
          {error}
        </div>
      )}
      {res && (
        <div data-testid="email-result">
          <p>
            الحكم:{" "}
            <span className={`badge ${res.verdict}`}>
              {VERDICT_LABELS[res.verdict] ?? res.verdict}
            </span>{" "}
            {res.partial && <span className="badge">جزئي (partial)</span>}{" "}
            {res.ai_used ? (
              <span className="badge">استُخدم الذكاء الاصطناعي</span>
            ) : (
              <span className="badge">فحوص محلية فقط</span>
            )}
          </p>
          {res.ai_note && <div className="notice">{AI_NOTE_LABELS[res.ai_note] ?? res.ai_note}</div>}
          {res.reasons.length > 0 && (
            <>
              <h3>الأسباب</h3>
              <ul className="reasons">
                {res.reasons.map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>
            </>
          )}
          <h3>النصيحة</h3>
          <p>{res.advice}</p>
        </div>
      )}
    </div>
  );
}
