import { useState } from "react";
import { api, ApiError, EmailResponse, User } from "../api";

export const VERDICT_LABELS: Record<string, string> = {
  phishing: "Phishing (phishing)",
  suspicious: "Suspicious (suspicious)",
  inconclusive: "Inconclusive (inconclusive) — do not treat as safe",
  no_signs_found: "No signs of phishing (no_signs_found)",
};

export const AI_NOTE_LABELS: Record<string, string> = {
  ai_not_permitted:
    "Email was not sent to AI: ABAC policy did not permit it (ai_consent required). Result is from local checks only.",
  ai_not_configured:
    "No AI provider is configured on the server. Result is from local checks only.",
  ai_disabled_by_request: "You disabled AI for this request. Result is from local checks only.",
};

export default function EmailPage({ user }: { user: User }) {
  const [text, setText] = useState("");
  const [lang, setLang] = useState("en");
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
      setError(e instanceof ApiError ? e.message : "An unexpected error occurred.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <h2>Single email analysis</h2>
      <p className="small">
        Sensitivity is fixed to <span className="mono">internal</span> on the server for this route.
        {!user.ai_consent &&
          " Your account does not have ai_consent, so the email text will not leave the server and the result will be local only."}
      </p>
      <label htmlFor="email-text">Email text</label>
      <textarea
        id="email-text"
        rows={10}
        value={text}
        onChange={(e) => setText(e.target.value)}
        placeholder="Paste the email text here…"
      />
      <div className="inline">
        <div>
          <label htmlFor="email-lang">Response language</label>
          <select id="email-lang" value={lang} onChange={(e) => setLang(e.target.value)}>
            <option value="ar">Arabic</option>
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
          Allow sending content to AI (when permitted by ABAC)
        </label>
      </div>
      <p>
        <button onClick={() => void analyze()} disabled={busy || !text.trim()}>
          {busy ? "Analyzing…" : "Analyze"}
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
            Verdict:{" "}
            <span className={`badge ${res.verdict}`}>
              {VERDICT_LABELS[res.verdict] ?? res.verdict}
            </span>{" "}
            {res.partial && <span className="badge">Partial (partial)</span>}{" "}
            {res.ai_used ? (
              <span className="badge">AI used</span>
            ) : (
              <span className="badge">Local checks only</span>
            )}
          </p>
          {res.ai_note && <div className="notice">{AI_NOTE_LABELS[res.ai_note] ?? res.ai_note}</div>}
          {res.reasons.length > 0 && (
            <>
              <h3>Reasons</h3>
              <ul className="reasons">
                {res.reasons.map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>
            </>
          )}
          <h3>Advice</h3>
          <p>{res.advice}</p>
        </div>
      )}
    </div>
  );
}
