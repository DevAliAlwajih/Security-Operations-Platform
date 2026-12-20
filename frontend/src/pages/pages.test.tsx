import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import LogsPage from "./LogsPage";
import EmailPage from "./EmailPage";
import BatchPage from "./BatchPage";
import { analyst, mockFetch } from "../testUtils";
import { setCsrfToken } from "../api";

beforeEach(() => setCsrfToken("csrf-123"));
afterEach(() => vi.unstubAllGlobals());

const quota = {
  global: { calls: 1, tokens: 10, max_calls: 200, max_tokens: 300000 },
  you: { calls: 1, tokens: 10, max_calls: 30, max_tokens: 60000 },
};

test("logs: ask shows plan, editing threshold re-executes without AI, rows expand", async () => {
  const plan = {
    question: "q",
    steps: [
      { op: "filter", conds: [{ field: "event", op: "eq", value: "login_failed" }] },
      { op: "group_count", group_by: "ip" },
      { op: "threshold", min: 5 },
    ],
  };
  const result = {
    kind: "groups",
    total: 1,
    lines_total: 0,
    groups: [{ key: "1.2.3.4", count: 7, lines: [10, 11], lines_total: 2 }],
    trace: [
      { index: 0, op: "filter", summary: "", in: 100, out: 20, kind: "rows", micros: 5 },
      { index: 1, op: "group_count", summary: "", in: 20, out: 3, kind: "groups", micros: 5 },
      { index: 2, op: "threshold", summary: "", in: 3, out: 1, kind: "groups", micros: 5 },
    ],
    truncated: false,
    elapsed_ms: 3,
  };
  const { calls } = mockFetch({
    "GET /api/logs": {
      body: {
        datasets: [
          {
            id: "ds1",
            name: "auth.log",
            department: "soc",
            sensitivity: "internal",
            records: 100,
            malformed: 2,
            loaded: "2026-12-19T00:00:00Z",
          },
        ],
      },
    },
    "GET /api/logs/quota": { body: quota },
    "POST /api/logs/ds1/ask": {
      body: {
        plan,
        source: "offline",
        degraded: true,
        ai_allowed: false,
        sanitized: "q",
        notes: [],
        result,
        elapsed_ms: 9,
      },
    },
    "POST /api/logs/ds1/execute": (init) => {
      const sent = JSON.parse(String(init.body));
      expect(sent.plan.steps[2].min).toBe(3);
      return { body: { plan: sent.plan, result } };
    },
    "POST /api/logs/ds1/rows": {
      body: { rows: [{ line: 10, raw: '{"event":"login_failed"}' }] },
    },
  });
  render(<LogsPage user={analyst} />);
  await screen.findByTestId("quota");
  fireEvent.change(screen.getByLabelText("Question"), { target: { value: "failed logins?" } });
  fireEvent.click(screen.getByRole("button", { name: "Ask" }));
  await screen.findByTestId("step-2");
  expect(screen.getByText(/Local \(offline\)/)).toBeInTheDocument();
  expect(screen.getByText("1.2.3.4")).toBeInTheDocument();
  expect(screen.queryByText(/السؤال|محلي \(offline\)|خطة التنفيذ/)).toBeNull();

  fireEvent.change(screen.getByLabelText("Minimum (min)"), { target: { value: "3" } });
  fireEvent.click(screen.getByRole("button", { name: /Re-run without AI/ }));
  await waitFor(() =>
    expect(calls.some((c) => c.url.endsWith("/execute"))).toBe(true),
  );

  fireEvent.click(screen.getByRole("button", { name: "Show raw lines" }));
  await screen.findByText(/10: \{"event":"login_failed"\}/);
});

test("email: inconclusive is never presented as safe and ai_note is explained", async () => {
  mockFetch({
    "POST /api/email/analyze": {
      body: {
        verdict: "inconclusive",
        reasons: [],
        advice: "لا تعتبره آمنًا",
        partial: true,
        ai_used: false,
        ai_note: "ai_not_permitted",
      },
    },
  });
  render(<EmailPage user={{ ...analyst, ai_consent: false }} />);
  fireEvent.change(screen.getByLabelText("Email text"), {
    target: { value: "verify at http://example.com" },
  });
  fireEvent.click(screen.getByRole("button", { name: "Analyze" }));
  const box = await screen.findByTestId("email-result");
  expect(box).toHaveTextContent("Inconclusive");
  expect(box).toHaveTextContent("do not treat as safe");
  expect(box).not.toHaveTextContent("No signs of phishing");
  expect(box).toHaveTextContent(/ABAC policy did not permit it/);
  expect(screen.queryByText(/غير حاسم|تحليل بريد واحد|الأسباب/)).toBeNull();
});

test("email: phishing verdict with AI used", async () => {
  mockFetch({
    "POST /api/email/analyze": {
      body: {
        verdict: "phishing",
        reasons: ["رابط مضلل"],
        advice: "لا تنقر",
        partial: false,
        ai_used: true,
      },
    },
  });
  render(<EmailPage user={analyst} />);
  fireEvent.change(screen.getByLabelText("Email text"), { target: { value: "x" } });
  fireEvent.click(screen.getByRole("button", { name: "Analyze" }));
  await screen.findByText(/Phishing/);
  expect(screen.getByText("AI used")).toBeInTheDocument();
  expect(screen.getByText("رابط مضلل")).toBeInTheDocument();
});

class FakeEventSource {
  static last: FakeEventSource | null = null;
  listeners: Record<string, ((ev: MessageEvent) => void)[]> = {};
  onerror: (() => void) | null = null;
  url: string;
  constructor(url: string) {
    this.url = url;
    FakeEventSource.last = this;
  }
  addEventListener(type: string, fn: (ev: MessageEvent) => void) {
    (this.listeners[type] ??= []).push(fn);
  }
  emit(type: string, data: unknown) {
    for (const fn of this.listeners[type] ?? []) {
      fn({ data: JSON.stringify(data) } as MessageEvent);
    }
  }
  close() {}
}

test("batch: submit streams SSE results and shows summary", async () => {
  vi.stubGlobal("EventSource", FakeEventSource);
  const { calls } = mockFetch({
    "POST /api/email/batches": {
      status: 202,
      body: {
        batch_id: "b1",
        total: 2,
        events_url: "/api/email/batches/b1/events",
        results_url: "/api/email/batches/b1/results",
        ai_used: false,
        ai_note: "ai_not_permitted",
      },
    },
  });
  render(<BatchPage user={analyst} />);
  const input = screen.getByLabelText(".eml files") as HTMLInputElement;
  const f1 = new File(["a"], "a.eml", { type: "message/rfc822" });
  const f2 = new File(["b"], "b.eml", { type: "message/rfc822" });
  fireEvent.change(input, { target: { files: [f1, f2] } });
  fireEvent.click(screen.getByRole("button", { name: "Submit batch" }));
  await waitFor(() => expect(FakeEventSource.last).not.toBeNull());
  expect(FakeEventSource.last!.url).toBe("/api/email/batches/b1/events");
  const submit = calls.find((c) => c.url.startsWith("/api/email/batches?"));
  expect(new Headers(submit?.init.headers).get("X-CSRF-Token")).toBe("csrf-123");
  expect(submit?.init.body).toBeInstanceOf(FormData);

  act(() => {
    FakeEventSource.last!.emit("file_result", {
      seq: 2,
      type: "file_result",
      index: 0,
      filename: "a.eml",
      status: "done",
      verdict: { label: "phishing", score: 0.95, reasons: ["رابط"], source: "heuristics" },
      summary: { from: "x@y.z", subject: "Verify", linkCount: 1, linkMismatches: 1, attachments: 0 },
      at: "2026-12-19T00:00:00Z",
    });
    FakeEventSource.last!.emit("file_result", {
      seq: 3,
      type: "file_result",
      index: 1,
      filename: "b.eml",
      status: "done",
      verdict: { label: "inconclusive", score: 0.1, reasons: [], source: "heuristics" },
      at: "2026-12-19T00:00:01Z",
    });
    FakeEventSource.last!.emit("batch_done", {
      seq: 4,
      type: "batch_done",
      index: 0,
      total: 2,
      counts: { done: 2, errored: 0 },
      at: "2026-12-19T00:00:02Z",
    });
  });
  await screen.findByText(/Batch completed: 2 result\(s\) of 2/);
  expect(screen.getAllByTestId("batch-row")).toHaveLength(2);
  expect(screen.getByText(/Inconclusive/)).toBeInTheDocument();
  expect(screen.queryByText(/اكتملت الدفعة|أرسل الدفعة|تحليل دفعة بريد/)).toBeNull();
});
