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
      setError(err instanceof ApiError ? err.message : "An unexpected error occurred.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-wrap">
      <div className="card login-card">
        <h1>Security Operations Platform</h1>
        <p className="small">
          Phishing analysis and log investigation behind ABAC.
        </p>
        <form onSubmit={submit}>
          <label htmlFor="username">Username</label>
          <input
            id="username"
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            required
          />
          <label htmlFor="password">Password</label>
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
              {busy ? "Signing in…" : "Sign in"}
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
      setError(err instanceof ApiError ? err.message : "An unexpected error occurred.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <h2>Change password</h2>
      <p className="small">
        At least 12 characters, and must not contain your username. Changing it signs out all other sessions.
      </p>
      <form onSubmit={submit}>
        <label htmlFor="cur-pw">Current password</label>
        <input
          id="cur-pw"
          type="password"
          autoComplete="current-password"
          value={current}
          onChange={(e) => setCurrent(e.target.value)}
          required
        />
        <label htmlFor="new-pw">New password</label>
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
        {done && <div className="okbox">Password changed.</div>}
        <p>
          <button type="submit" disabled={busy}>
            {busy ? "Changing…" : "Change password"}
          </button>{" "}
          <button type="button" className="ghost" onClick={onDone}>
            Close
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
        <p>Checking session…</p>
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
    { id: "logs", label: "Log investigation" },
    { id: "email", label: "Email analysis" },
    { id: "batch", label: "Batch .eml" },
    ...(canAudit ? [{ id: "audit" as Page, label: "Audit log" }] : []),
  ];

  async function logout() {
    await api.logout().catch(() => {});
    setUser(null);
  }

  return (
    <div className="shell">
      <aside className="sidebar">
        <div>
          <h1>Security Operations Platform</h1>
          <div className="sub">ABAC-protected workspace</div>
        </div>
        <nav className="nav" aria-label="Navigation">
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
            ai_consent: {user.ai_consent ? "yes" : "no"}
          </div>
          <div className="row">
            <button className="ghost" onClick={() => setShowPw((v) => !v)}>
              Password
            </button>
            <button className="danger" onClick={() => void logout()}>
              Sign out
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
