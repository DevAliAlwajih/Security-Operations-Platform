import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import App from "./App";
import { analyst, authBody, mockFetch } from "./testUtils";
import { setCsrfToken } from "./api";

const emptyLogs = {
  "GET /api/logs": { body: { datasets: [] } },
  "GET /api/logs/quota": {
    body: {
      global: { calls: 0, tokens: 0, max_calls: 200, max_tokens: 300000 },
      you: { calls: 0, tokens: 0, max_calls: 30, max_tokens: 60000 },
    },
  },
};

beforeEach(() => setCsrfToken(""));
afterEach(() => vi.unstubAllGlobals());

test("shows login when there is no session, then logs in", async () => {
  const { calls } = mockFetch({
    "GET /api/auth/me": { status: 401, body: { error: "unauthorized" } },
    "POST /api/auth/login": { body: authBody() },
    ...emptyLogs,
  });
  render(<App />);
  await screen.findByLabelText("اسم المستخدم");
  fireEvent.change(screen.getByLabelText("اسم المستخدم"), { target: { value: "alice" } });
  fireEvent.change(screen.getByLabelText("كلمة المرور"), { target: { value: "secret-password" } });
  fireEvent.click(screen.getByRole("button", { name: "تسجيل الدخول" }));
  await screen.findByText("تحقيق السجلات (LogSentinel)");
  expect(screen.getByText("alice")).toBeInTheDocument();
  // Analyst must not see the audit nav item.
  expect(screen.queryByRole("button", { name: "سجل التدقيق" })).toBeNull();
  const login = calls.find((c) => c.url === "/api/auth/login");
  expect(JSON.parse(String(login?.init.body))).toEqual({
    username: "alice",
    password: "secret-password",
  });
});

test("restores session via /me and sends CSRF header on mutations", async () => {
  const { calls } = mockFetch({
    "GET /api/auth/me": { body: authBody() },
    "POST /api/auth/logout": { body: { status: "logged_out" } },
    ...emptyLogs,
  });
  render(<App />);
  await screen.findByText("alice");
  fireEvent.click(screen.getByRole("button", { name: "تسجيل الخروج" }));
  await screen.findByLabelText("اسم المستخدم");
  const logout = calls.find((c) => c.url === "/api/auth/logout");
  const headers = new Headers(logout?.init.headers);
  expect(headers.get("X-CSRF-Token")).toBe("csrf-123");
  expect(logout?.init.credentials).toBe("same-origin");
});

test("auditor sees audit nav and 403 is handled gracefully", async () => {
  mockFetch({
    "GET /api/auth/me": {
      body: authBody({ ...analyst, username: "audrey", role: "auditor" }),
    },
    "GET /api/audit": { status: 403, body: { error: "forbidden" } },
    ...emptyLogs,
  });
  render(<App />);
  await screen.findByText("audrey");
  fireEvent.click(screen.getByRole("button", { name: "سجل التدقيق" }));
  await screen.findByText(/ليست لديك صلاحية قراءة سجل التدقيق/);
});

test("login failure shows Arabic error", async () => {
  mockFetch({
    "GET /api/auth/me": { status: 401, body: { error: "unauthorized" } },
    "POST /api/auth/login": { status: 401, body: { error: "invalid_credentials" } },
  });
  render(<App />);
  await screen.findByLabelText("اسم المستخدم");
  fireEvent.change(screen.getByLabelText("اسم المستخدم"), { target: { value: "alice" } });
  fireEvent.change(screen.getByLabelText("كلمة المرور"), { target: { value: "wrong" } });
  fireEvent.click(screen.getByRole("button", { name: "تسجيل الدخول" }));
  await waitFor(() =>
    expect(screen.getByRole("alert")).toHaveTextContent("اسم المستخدم أو كلمة المرور غير صحيحة"),
  );
});
