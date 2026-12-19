package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStaticServesSPAAndAssetsOnly(t *testing.T) {
	e := newEnv(t, nil)
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html>app</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "assets", "app.js"), []byte("console.log(1)"), 0o644); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(filepath.Dir(dir), "secret.txt")
	if err := os.WriteFile(secret, []byte("topsecret"), 0o644); err != nil {
		t.Fatal(err)
	}
	e.rt.Static(dir)
	e.h = e.rt.Handler()
	c := e.client()

	for path, want := range map[string]string{
		"/":              "<html>app</html>",
		"/logs":          "<html>app</html>", // SPA fallback
		"/assets/app.js": "console.log(1)",
	} {
		rec := c.do("GET", path, nil, nil)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), want) {
			t.Errorf("GET %s: %d %q", path, rec.Code, rec.Body.String())
		}
	}
	for _, path := range []string{"/api/nope", "/assets/missing.js", "/../secret.txt", "/assets/../secret.txt", "/%2e%2e/secret.txt"} {
		rec := c.do("GET", path, nil, nil)
		if strings.Contains(rec.Body.String(), "topsecret") {
			t.Errorf("GET %s leaked file outside static dir", path)
		}
		if rec.Code == 200 && path != "/assets/../secret.txt" {
			// Cleaned in-dir paths may fall back to the SPA, but never to the secret.
			t.Errorf("GET %s: unexpected 200 %q", path, rec.Body.String())
		}
	}
	// API routes still win over the static catch-all.
	if rec := c.do("GET", "/api/health", nil, nil); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"ok"`) {
		t.Errorf("health shadowed by static: %d %s", rec.Code, rec.Body.String())
	}
	if rec := c.do("GET", "/api/auth/me", nil, nil); rec.Code != 401 {
		t.Errorf("protected route shadowed by static: %d", rec.Code)
	}
}
