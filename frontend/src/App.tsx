import { FormEvent, useCallback, useEffect, useState } from "react";
import { api, ApiError, setUnauthorizedHandler, User } from "./api";
import LogsPage from "./pages/LogsPage";
import EmailPage from "./pages/EmailPage";
import BatchPage from "./pages/BatchPage";
import AuditPage from "./pages/AuditPage";

type Page = "logs" | "email" | "batch" | "audit";

function Login({ onLogin }: { onLogin: (u: User) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      const r = await api.login(username.trim(), password);
      onLogin(r.user);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "حدث خطأ غير متوقع");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <div className="card login-card">
        <h1>منصة العمليات الأمنية</h1>
        <p className="small">
          Security Operations Platform — تحليل التصيّد وتحقيق السجلات خلف ABAC.
        </p>
        <form onSubmit={submit}>
          <label htmlFor="username">اسم المستخدم</label>
          <input
            id="username"
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            required
          />
          <label htmlFor="password">كلمة المرور</label>
          <input
            id="password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />
          {error && (
            <div className="error" role="alert">
              {error}
            </div>
          )}
          <p>
            <button type="submit" disabled={busy} style={{ width: "100%" }}>
              {busy ? "جارٍ الدخول…" : "تسجيل الدخول"}
            </button>
          </p>
        </form>
      </div>
    </div>
  );
}

function ChangePassword({ onDone }: { onDone: () => void }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [error, setError] = useState("");
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      await api.changePassword(current, next);
      setDone(true);
      setCurrent("");
      setNext("");
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "حدث خطأ غير متوقع");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <h2>تغيير كلمة المرور</h2>
      <p className="small">
        12 حرفًا على الأقل، ولا تحتوي اسم المستخدم. تغييرها يُخرج كل الجلسات الأخرى.
      </p>
      <form onSubmit={submit}>
        <label htmlFor="cur-pw">كلمة المرور الحالية</label>
        <input
          id="cur-pw"
          type="password"
          autoComplete="current-password"
          value={current}
          onChange={(e) => setCurrent(e.target.value)}
          required
        />
        <label htmlFor="new-pw">كلمة المرور الجديدة</label>
        <input
          id="new-pw"
          type="password"
          autoComplete="new-password"
          value={next}
          onChange={(e) => setNext(e.target.value)}
          required
        />
        {error && (
          <div className="error" role="alert">
            {error}
          </div>
        )}
        {done && <div className="okbox">تم تغيير كلمة المرور.</div>}
        <p>
          <button type="submit" disabled={busy}>
            {busy ? "جارٍ التغيير…" : "غيّر كلمة المرور"}
          </button>{" "}
          <button type="button" className="ghost" onClick={onDone}>
            إغلاق
          </button>
        </p>
      </form>
    </div>
  );
}

export default function App() {
  const [user, setUser] = useState<User | null>(null);
  const [checking, setChecking] = useState(true);
  const [page, setPage] = useState<Page>("logs");
  const [showPw, setShowPw] = useState(false);

  const toLogin = useCallback(() => {
    setUser(null);
    setChecking(false);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(toLogin);
    let alive = true;
    api
      .me()
      .then((r) => {
        if (alive) setUser(r.user);
      })
      .catch(() => {
        if (alive) setUser(null);
      })
      .finally(() => {
        if (alive) setChecking(false);
      });
    return () => {
      alive = false;
      setUnauthorizedHandler(null);
    };
  }, [toLogin]);

  if (checking) {
    return (
      <div className="login-wrap">
        <p>جارٍ التحقق من الجلسة…</p>
      </div>
    );
  }
  if (!user) {
    return (
      <Login
        onLogin={(u) => {
          setUser(u);
          setPage("logs");
        }}
      />
    );
  }

  const canAudit = user.role === "auditor" || user.role === "admin";
  const nav: { id: Page; label: string }[] = [
    { id: "logs", label: "تحقيق السجلات" },
    { id: "email", label: "تحليل بريد" },
    { id: "batch", label: "دفعة بريد .eml" },
    ...(canAudit ? [{ id: "audit" as Page, label: "سجل التدقيق" }] : []),
  ];

  async function logout() {
    await api.logout().catch(() => {});
    setUser(null);
  }

  return (
    <div className="shell">
      <aside className="sidebar">
        <div>
          <h1>منصة العمليات الأمنية</h1>
          <div className="sub">Security Operations Platform · ABAC</div>
        </div>
        <nav className="nav" aria-label="التنقل">
          {nav.map((n) => (
            <button
              key={n.id}
              className={page === n.id ? "active" : ""}
              onClick={() => setPage(n.id)}
            >
              {n.label}
            </button>
          ))}
        </nav>
        <div className="userbox">
          <div>
            <strong>{user.username}</strong>
          </div>
          <div className="small" style={{ color: "#94a3b8" }}>
            {user.role} · {user.department} · clearance: {user.clearance}
            <br />
            ai_consent: {user.ai_consent ? "نعم" : "لا"}
          </div>
          <div className="row">
            <button className="ghost" onClick={() => setShowPw((v) => !v)}>
              كلمة المرور
            </button>
            <button className="danger" onClick={() => void logout()}>
              تسجيل الخروج
            </button>
          </div>
        </div>
      </aside>
      <main className="main">
        {showPw && <ChangePassword onDone={() => setShowPw(false)} />}
        {page === "logs" && <LogsPage user={user} />}
        {page === "email" && <EmailPage user={user} />}
        {page === "batch" && <BatchPage user={user} />}
        {page === "audit" && canAudit && <AuditPage />}
      </main>
    </div>
  );
}
