// Shared fetch mock: routes keyed by "METHOD /path" (query string ignored).
export interface MockRoute {
  status?: number;
  body?: unknown;
}

export function mockFetch(routes: Record<string, MockRoute | ((init: RequestInit) => MockRoute)>) {
  const calls: { url: string; init: RequestInit }[] = [];
  const fn = vi.fn(async (url: string, init: RequestInit = {}) => {
    calls.push({ url, init });
    const path = url.split("?")[0];
    const key = `${(init.method ?? "GET").toUpperCase()} ${path}`;
    const route = routes[key];
    const r: MockRoute =
      typeof route === "function" ? route(init) : route ?? { status: 404, body: { error: "not_found" } };
    return {
      ok: (r.status ?? 200) < 400,
      status: r.status ?? 200,
      text: async () => (r.body === undefined ? "" : JSON.stringify(r.body)),
    } as Response;
  });
  vi.stubGlobal("fetch", fn);
  return { fn, calls };
}

export const analyst = {
  id: "u1",
  username: "alice",
  role: "analyst",
  department: "soc",
  clearance: "confidential",
  ai_consent: true,
};

export function authBody(user = analyst) {
  return { user, csrf_token: "csrf-123", expires: "2026-12-20T00:00:00Z" };
}
