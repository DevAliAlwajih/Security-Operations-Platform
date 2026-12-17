package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"securityplatform/internal/identity"
)

func runArgs(t *testing.T, stdin, env string, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), func(k string) string {
		if k == "SP_PASSWORD" {
			return env
		}
		return ""
	}, &out, &errb)
	return code, out.String(), errb.String()
}

func TestCreateUserFromEnvAndStdin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	code, out, errs := runArgs(t, "", "a long enough passphrase 1", "-users", path, "-username", "Alice", "-role", "analyst", "-department", "soc", "-clearance", "confidential")
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	if strings.Contains(out+errs, "passphrase") {
		t.Fatal("password must never be echoed")
	}
	code, _, errs = runArgs(t, "second long passphrase 22\r\n", "", "-users", path, "-username", "bob", "-role", "auditor", "-department", "risk")
	if code != 0 {
		t.Fatalf("stdin: %d %s", code, errs)
	}
	st, err := identity.OpenFileStore(path)
	if err != nil {
		t.Fatal(err)
	}
	u, ok := st.ByUsername("alice")
	if !ok || u.Role != "analyst" || u.Clearance != "confidential" || !strings.HasPrefix(u.PasswordHash, "pbkdf2-sha256$") {
		t.Fatalf("%+v", u)
	}
	if ok, _ := (identity.Hasher{}).Verify("a long enough passphrase 1", u.PasswordHash); !ok {
		t.Fatal("stored hash must verify")
	}
	if st2, _ := os.Stat(path); st2.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("user file must be private: %v", st2.Mode())
	}
}

func TestRejections(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users.json")
	good := "a long enough passphrase 1"
	cases := map[string][]string{
		"bad role":      {"-users", path, "-username", "carol", "-role", "root", "-department", "x"},
		"bad clearance": {"-users", path, "-username", "carol", "-clearance", "topsecret", "-department", "x"},
		"bad username":  {"-users", path, "-username", "Bad Name!", "-department", "x"},
		"no department": {"-users", path, "-username", "carol"},
		"unknown flag":  {"-password", good},
	}
	for name, a := range cases {
		if code, _, _ := runArgs(t, "", good, a...); code == 0 {
			t.Errorf("%s must fail", name)
		}
	}
	if code, _, _ := runArgs(t, "", "short", "-users", path, "-username", "carol", "-department", "x"); code == 0 {
		t.Error("weak password must fail")
	}
	if code, _, _ := runArgs(t, "", "carol-carol-carol-1", "-users", path, "-username", "carol", "-department", "x"); code == 0 {
		t.Error("password containing the username must fail")
	}
	if code, _, _ := runArgs(t, "", "", "-users", path, "-username", "carol", "-department", "x"); code == 0 {
		t.Error("no password at all must fail")
	}
	runArgs(t, "", good, "-users", path, "-username", "dave", "-department", "x")
	if code, _, _ := runArgs(t, "", good, "-users", path, "-username", "DAVE", "-department", "x"); code == 0 {
		t.Error("duplicate username (case-insensitive) must fail")
	}
}
