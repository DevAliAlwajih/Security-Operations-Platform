// API client for the Security Operations Platform backend.
// Same-origin only: the session cookie is HttpOnly and the CSRF token lives
// in memory (never localStorage). Mutations send X-CSRF-Token, as the
// backend guard requires.

export type Sensitivity = "public" | "internal" | "confidential" | "restricted";
export const SENSITIVITIES: Sensitivity[] = ["public", "internal", "confidential", "restricted"];

export interface User {
  id: string;
  username: string;
  role: string;
  department: string;
  clearance: string;
  ai_consent: boolean;
}

export interface AuthResponse {
  user: User;
  csrf_token: string;
  expires: string;
}

export interface DatasetSummary {
  id: string;
  name: string;
  department: string;
  sensitivity: string;
  records: number;
  malformed: number;
  loaded: string;
}

export interface LoadResponse {
  dataset_id: string;
  lines: number;
  records: number;
  malformed: number;
  blank: number;
  malformed_by_reason: Record<string, number>;
  truncated: boolean;
  truncated_why?: string;
  sensitivity: string;
  department: string;
}

export interface Cond {
  field: string;
  op: string;
  value?: string;
  values?: string[];
}

export interface Stage {
  conds: Cond[];
  min_count?: number;
}

export interface PlanStep {
  op: string;
  label?: string;
  conds?: Cond[];
  group_by?: string;
  min?: number;
  max?: number;
  key?: string;
  first?: Stage;
  then?: Stage;
  within_minutes?: number;
  sort_by?: string;
  desc?: boolean;
  limit?: number;
}

export interface Plan {
  question?: string;
  steps: PlanStep[];
}

export interface GroupDTO {
  key: string;
  count: number;
  lines: number[];
  lines_total: number;
  detail?: string;
}

export interface StepTrace {
  index: number;
  op: string;
  summary: string;
  in: number;
  out: number;
  kind: string;
  micros: number;
}

export interface ResultDTO {
  kind: string;
  total: number;
  lines?: number[];
  lines_total: number;
  groups?: GroupDTO[];
  trace: StepTrace[];
  truncated: boolean;
  elapsed_ms: number;
}

export interface AskResponse {
  plan: Plan;
  source: string;
  degraded: boolean;
  ai_allowed: boolean;
  sanitized: string;
  notes: string[];
  result: ResultDTO;
  elapsed_ms: number;
}

export interface Quota {
  global: { calls: number; tokens: number; max_calls: number; max_tokens: number };
  you: { calls: number; tokens: number; max_calls: number; max_tokens: number };
}

export interface EmailResponse {
  verdict: string;
  reasons: string[];
  advice: string;
  partial: boolean;
  ai_used: boolean;
  ai_note?: string;
}

export interface BatchSubmitResponse {
  batch_id: string;
  total: number;
  events_url: string;
  results_url: string;
  ai_used: boolean;
  ai_note?: string;
}

export interface BatchVerdict {
  label: string;
  score: number;
  reasons: string[];
  source: string;
}

export interface BatchEvent {
  seq: number;
  type: string;
  index: number;
  filename?: string;
  status?: string;
  verdict?: BatchVerdict;
  summary?: {
    from: string;
    replyTo?: string;
    subject: string;
    spf?: string;
    dkim?: string;
    dmarc?: string;
    linkCount: number;
    linkMismatches: number;
    attachments: number;
  };
  error?: string;
  total?: number;
  counts?: { done: number; errored: number };
  at: string;
  elapsedMs?: number;
}

export interface BatchResults {
  batch_id: string;
  done: boolean;
  total: number;
  events: BatchEvent[];
}

export interface AuditEvent {
  time: string;
  policy_version: string;
  subject: string;
  action: string;
  resource_type: string;
  resource_id: string;
  allowed: boolean;
  reason: string;
  permits?: string[];
  forbids?: string[];
  errors?: number;
}

export class ApiError extends Error {
  status: number;
  code: string;
  constructor(status: number, code: string) {
    super(messageFor(status, code));
    this.status = status;
    this.code = code;
  }
}

const MESSAGES: Record<string, string> = {
  too_many_attempts: "محاولات كثيرة، انتظر ثم حاول مجددًا",
  weak_password: "كلمة المرور الجديدة ضعيفة: 12 حرفًا على الأقل وبدون اسم المستخدم",
  invalid_credentials: "اسم المستخدم أو كلمة المرور غير صحيحة",
  unauthorized: "انتهت الجلسة، سجّل الدخول من جديد",
  forbidden: "ليست لديك صلاحية لهذا الإجراء (ABAC)",
  csrf: "فشل فحص CSRF، حدّث الصفحة وحاول مجددًا",
  cross_site: "طلب من مصدر غير موثوق",
  too_many_requests: "محاولات كثيرة، انتظر قليلًا ثم حاول",
  too_many_uploads: "رفع آخر قيد المعالجة، انتظر ثم حاول",
  busy: "الخادم مشغول حاليًا، حاول بعد قليل",
  busy_do_not_treat_as_safe: "الخادم مشغول؛ لم يتم التحليل، فلا تعتبر البريد آمنًا",
  analysis_failed_do_not_treat_as_safe: "فشل التحليل؛ لا تعتبر البريد آمنًا",
  empty_email: "نص البريد فارغ",
  email_too_large: "نص البريد أكبر من الحد المسموح (20KB)",
  unsupported_language: "لغة غير مدعومة",
  empty_file: "الملف فارغ",
  file_too_large: "الملف أكبر من الحد المسموح",
  upload_too_large: "حجم الرفع أكبر من الحد المسموح",
  bad_name: "اسم ملف غير صالح",
  could_not_parse_file: "تعذّر تحليل الملف",
  could_not_read_upload: "تعذّر قراءة الرفع",
  bad_upload: "صيغة رفع غير صالحة",
  no_files: "لم تُختر أي ملفات",
  too_many_files: "الحد الأقصى 20 ملفًا في الدفعة",
  not_found: "غير موجود أو لم يعد متاحًا",
  body_too_large: "حجم الطلب أكبر من الحد المسموح",
  bad_json: "طلب غير صالح",
  bad_limit: "قيمة limit غير صالحة",
  timed_out_executing_plan: "انتهت مهلة التنفيذ",
  internal: "خطأ داخلي في الخادم",
};

export function messageFor(status: number, code: string): string {
  if (MESSAGES[code]) return MESSAGES[code];
  if (status === 401) return MESSAGES.unauthorized;
  if (status === 403) return MESSAGES.forbidden;
  if (status === 429) return MESSAGES.too_many_requests;
  // Free-form backend messages (plan validation etc.) are shown as-is.
  return code || `خطأ ${status}`;
}

let csrfToken = "";
let onUnauthorized: (() => void) | null = null;

export function setCsrfToken(t: string) {
  csrfToken = t;
}
export function getCsrfToken() {
  return csrfToken;
}
export function setUnauthorizedHandler(fn: (() => void) | null) {
  onUnauthorized = fn;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (init.body != null && typeof init.body === "string" && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (method !== "GET" && method !== "HEAD" && csrfToken) {
    headers.set("X-CSRF-Token", csrfToken);
  }
  let resp: Response;
  try {
    resp = await fetch(path, { ...init, method, headers, credentials: "same-origin" });
  } catch {
    throw new ApiError(0, "تعذّر الاتصال بالخادم");
  }
  const text = await resp.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!resp.ok) {
    const code =
      data && typeof data === "object" && "error" in data
        ? String((data as { error: unknown }).error)
        : "";
    if (resp.status === 401 && onUnauthorized) onUnauthorized();
    throw new ApiError(resp.status, code);
  }
  return data as T;
}

const json = (v: unknown) => JSON.stringify(v);

export const api = {
  async login(username: string, password: string): Promise<AuthResponse> {
    const r = await request<AuthResponse>("/api/auth/login", {
      method: "POST",
      body: json({ username, password }),
    });
    setCsrfToken(r.csrf_token);
    return r;
  },
  async me(): Promise<AuthResponse> {
    const r = await request<AuthResponse>("/api/auth/me");
    setCsrfToken(r.csrf_token);
    return r;
  },
  async logout(): Promise<void> {
    try {
      await request("/api/auth/logout", { method: "POST", body: json({}) });
    } finally {
      setCsrfToken("");
    }
  },
  async changePassword(current: string, next: string): Promise<AuthResponse> {
    const r = await request<AuthResponse>("/api/auth/password", {
      method: "PUT",
      body: json({ current_password: current, new_password: next }),
    });
    setCsrfToken(r.csrf_token);
    return r;
  },

  listDatasets: () =>
    request<{ datasets: DatasetSummary[] }>("/api/logs").then((r) => r.datasets ?? []),
  quota: () => request<Quota>("/api/logs/quota"),
  uploadDataset(file: File, sensitivity: Sensitivity): Promise<LoadResponse> {
    const name = file.name.replace(/[^\p{L}\p{N} ._-]/gu, "_").slice(0, 64);
    const q = new URLSearchParams({ sensitivity, name });
    return request<LoadResponse>(`/api/logs?${q}`, {
      method: "POST",
      body: file,
      headers: { "Content-Type": "application/octet-stream" },
    });
  },
  ask: (id: string, question: string) =>
    request<AskResponse>(`/api/logs/${encodeURIComponent(id)}/ask`, {
      method: "POST",
      body: json({ question }),
    }),
  execute: (id: string, plan: Plan) =>
    request<{ plan: Plan; result: ResultDTO }>(`/api/logs/${encodeURIComponent(id)}/execute`, {
      method: "POST",
      body: json({ plan }),
    }),
  rows: (id: string, lines: number[]) =>
    request<{ rows: { line: number; raw: string; truncated?: boolean }[] }>(
      `/api/logs/${encodeURIComponent(id)}/rows`,
      { method: "POST", body: json({ lines }) },
    ).then((r) => r.rows ?? []),

  analyzeEmail: (email: string, language: string, useAI: boolean) =>
    request<EmailResponse>("/api/email/analyze", {
      method: "POST",
      body: json({ email, language, use_ai: useAI }),
    }),

  submitBatch(
    files: File[],
    sensitivity: Sensitivity,
    useAI: boolean,
  ): Promise<BatchSubmitResponse> {
    const fd = new FormData();
    for (const f of files) fd.append("files", f, f.name);
    const q = new URLSearchParams({ sensitivity, use_ai: String(useAI) });
    return request<BatchSubmitResponse>(`/api/email/batches?${q}`, {
      method: "POST",
      body: fd,
    });
  },
  batchResults: (id: string) =>
    request<BatchResults>(`/api/email/batches/${encodeURIComponent(id)}/results`),

  audit: (limit: number) =>
    request<{ events: AuditEvent[] }>(`/api/audit?limit=${limit}`).then((r) => r.events ?? []),
};

export function clearanceAllows(clearance: string, sensitivity: Sensitivity): boolean {
  const ci = SENSITIVITIES.indexOf(clearance as Sensitivity);
  return ci >= 0 && SENSITIVITIES.indexOf(sensitivity) <= ci;
}
