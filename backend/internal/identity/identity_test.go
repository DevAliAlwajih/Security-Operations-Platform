package identity

import (
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

var fast = Hasher{Iterations: 1000}

func TestHashVerifyRoundTrip(t *testing.T) {
	h1, err := fast.Hash("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	h2, _ := fast.Hash("correct horse battery")
	if h1 == h2 {
		t.Fatal("two hashes of the same password must use different salts")
	}
	if !strings.HasPrefix(h1, "pbkdf2-sha256$1000$") {
		t.Fatalf("format: %s", h1)
	}
	for _, c := range []struct {
		pw   string
		want bool
	}{{"correct horse battery", true}, {"correct horse batterY", false}, {"", false}, {strings.Repeat("a", MaxPasswordBytes+1), false}} {
		ok, err := fast.Verify(c.pw, h1)
		if err != nil || ok != c.want {
			t.Errorf("Verify(%q) = %v, %v", c.pw, ok, err)
		}
	}
	if _, err := fast.Hash(strings.Repeat("a", MaxPasswordBytes+1)); err == nil {
		t.Fatal("over-long passwords must not be hashed")
	}
}

// RFC 7914 section 11, first PBKDF2-HMAC-SHA-256 vector, checks that the primitive behaves like the standard says.
func TestPBKDF2KnownAnswer(t *testing.T) {
	key, err := pbkdf2.Key(sha256.New, "passwd", []byte("salt"), 1, 64)
	if err != nil {
		t.Fatal(err)
	}
	want := "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
	if hex.EncodeToString(key) != want {
		t.Fatalf("got %x", key)
	}
	enc := fmt.Sprintf("pbkdf2-sha256$1$%s$%s", b64.EncodeToString([]byte("salt")), b64.EncodeToString(key))
	// A salt shorter than 8 bytes is refused by Verify on purpose, so only the primitive is checked above.
	if ok, err := fast.Verify("passwd", enc); ok || err == nil {
		t.Fatal("a 4-byte salt must be rejected")
	}
}

func TestVerifyRejectsHostileHashes(t *testing.T) {
	good, _ := fast.Hash("correct horse battery")
	parts := strings.Split(good, "$")
	salt, key := parts[2], parts[3]
	bad := map[string]string{
		"empty":           "",
		"plain text":      "password123",
		"wrong scheme":    "bcrypt$1000$" + salt + "$" + key,
		"too few parts":   "pbkdf2-sha256$1000$" + salt,
		"too many parts":  good + "$x",
		"zero iterations": "pbkdf2-sha256$0$" + salt + "$" + key,
		"negative":        "pbkdf2-sha256$-5$" + salt + "$" + key,
		"not a number":    "pbkdf2-sha256$abc$" + salt + "$" + key,
		"huge iterations": fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", MaxIterations+1, salt, key),
		"overflow":        "pbkdf2-sha256$99999999999999999999$" + salt + "$" + key,
		"bad salt base64": "pbkdf2-sha256$1000$!!!$" + key,
		"short salt":      "pbkdf2-sha256$1000$AAAA$" + key,
		"long salt":       "pbkdf2-sha256$1000$" + b64.EncodeToString(make([]byte, 65)) + "$" + key,
		"bad key base64":  "pbkdf2-sha256$1000$" + salt + "$!!!",
		"short key":       "pbkdf2-sha256$1000$" + salt + "$AAAA",
		"long key":        "pbkdf2-sha256$1000$" + salt + "$" + b64.EncodeToString(make([]byte, 65)),
	}
	for name, enc := range bad {
		start := time.Now()
		ok, err := fast.Verify("correct horse battery", enc)
		if ok || err == nil {
			t.Errorf("%s: must fail, got ok=%v err=%v", name, ok, err)
		}
		if time.Since(start) > 200*time.Millisecond {
			t.Errorf("%s: rejection must not do the hashing work", name)
		}
	}
}

func TestNeedsRehashAndDefaults(t *testing.T) {
	old, _ := Hasher{Iterations: 1000}.Hash("correct horse battery")
	if !(Hasher{Iterations: 2000}).NeedsRehash(old) || fast.NeedsRehash(old) || !fast.NeedsRehash("garbage") {
		t.Fatal("NeedsRehash must compare iteration counts and treat garbage as stale")
	}
	if (Hasher{}).iterations() != DefaultIterations || DefaultIterations < 600_000 {
		t.Fatal("default iterations must follow the OWASP minimum for PBKDF2-HMAC-SHA256")
	}
	h, err := Hasher{}.Hash("correct horse battery")
	if err != nil || !strings.HasPrefix(h, "pbkdf2-sha256$600000$") {
		t.Fatalf("default hash: %v %s", err, h)
	}
}

func TestValidatePassword(t *testing.T) {
	for pw, ok := range map[string]bool{
		"correct horse battery":  true,
		"كلمة سر طويلة جدا هنا":  true,
		"short":                  false,
		"elevenchars":            false,
		strings.Repeat("a", 20):  false, // one repeated character
		"my-alice-password-1!":   false, // contains username
		strings.Repeat("ab", 70): false, // over 128 bytes
		"bad\xffutf8-password-x": false,
	} {
		if err := ValidatePassword(pw, "alice"); (err == nil) != ok {
			t.Errorf("%q: err=%v want ok=%v", pw, err, ok)
		}
	}
}

func mkUser(id, name, role string) User {
	h, _ := fast.Hash("correct horse battery")
	return User{ID: id, Username: name, PasswordHash: h, Role: role, Department: "soc", Clearance: "internal"}
}

func TestStorePersistsAndReloads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "users.json")
	s, err := OpenFileStore(path)
	if err != nil || len(s.List()) != 0 {
		t.Fatalf("missing file must be an empty store: %v", err)
	}
	if err := s.Create(mkUser("u1", "alice", "analyst")); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(mkUser("u2", "bob", "auditor")); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("users file must be 0600: %v %v", err, st)
		}
	}
	re, err := OpenFileStore(path)
	if err != nil || len(re.List()) != 2 {
		t.Fatalf("reload: %v", err)
	}
	if u, ok := re.ByUsername("ALICE"); !ok || u.ID != "u1" {
		t.Fatal("username lookup must be case-insensitive")
	}
	if _, ok := re.ByID("nope"); ok {
		t.Fatal("unknown id must not be found")
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".users-*.tmp"))
	if len(left) != 0 {
		t.Fatalf("temp files left behind: %v", left)
	}
}

func TestStoreRejectsDuplicatesAndInvalidUsers(t *testing.T) {
	s, _ := OpenFileStore(filepath.Join(t.TempDir(), "u.json"))
	if err := s.Create(mkUser("u1", "alice", "analyst")); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(mkUser("u1", "other", "analyst")); err != ErrExists {
		t.Fatalf("duplicate id: %v", err)
	}
	if err := s.Create(mkUser("u9", "alice", "analyst")); err != ErrExists {
		t.Fatalf("duplicate username: %v", err)
	}
	bad := []User{
		mkUser("U1", "carol", "analyst"), mkUser("u3", "Carol", "analyst"), mkUser("u3", "ca", "analyst"),
		mkUser("u3", "carol", "superuser"), mkUser("u3", "carol", ""),
		func() User { u := mkUser("u3", "carol", "analyst"); u.PasswordHash = ""; return u }(),
		func() User { u := mkUser("u3", "carol", "analyst"); u.Department = "a b"; return u }(),
		func() User { u := mkUser("u3", "carol", "analyst"); u.Clearance = "Top Secret"; return u }(),
	}
	for i, u := range bad {
		if err := s.Create(u); err == nil {
			t.Errorf("case %d must be rejected: %+v", i, u)
		}
	}
	if len(s.List()) != 1 {
		t.Fatal("rejected users must not be stored")
	}
}

func TestStoreUpdateBumpsAttrVersionOnlyWhenAccessChanges(t *testing.T) {
	s, _ := OpenFileStore(filepath.Join(t.TempDir(), "u.json"))
	_ = s.Create(mkUser("u1", "alice", "analyst"))
	u, err := s.Update("u1", func(u *User) {})
	if err != nil || u.AttrVersion != 0 {
		t.Fatalf("no-op update must not bump: %+v %v", u, err)
	}
	for name, fn := range map[string]func(*User){
		"role":      func(u *User) { u.Role = "admin" },
		"dept":      func(u *User) { u.Department = "hr" },
		"clearance": func(u *User) { u.Clearance = "restricted" },
		"consent":   func(u *User) { u.AIConsent = true },
		"disabled":  func(u *User) { u.Disabled = true },
		"password":  func(u *User) { u.PasswordHash, _ = fast.Hash("another long password") },
	} {
		before, _ := s.ByID("u1")
		after, err := s.Update("u1", fn)
		if err != nil || after.AttrVersion != before.AttrVersion+1 {
			t.Errorf("%s: want bump from %d, got %+v %v", name, before.AttrVersion, after, err)
		}
	}
	// id and username cannot be changed; invalid results are rejected and leave the user as it was.
	v, _ := s.Update("u1", func(u *User) { u.ID, u.Username, u.AttrVersion = "x1", "mallory", 99 })
	if v.ID != "u1" || v.Username != "alice" || v.AttrVersion != 6 {
		t.Fatalf("identity fields and version are managed by the store: %+v", v)
	}
	if _, err := s.Update("u1", func(u *User) { u.Role = "root" }); err == nil {
		t.Fatal("invalid update must fail")
	}
	if got, _ := s.ByID("u1"); got.Role == "root" {
		t.Fatal("failed update must not be applied")
	}
	if _, err := s.Update("missing", func(*User) {}); err != ErrNotFound {
		t.Fatalf("missing user: %v", err)
	}
}

func TestStoreRollsBackWhenPersistenceFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "u.json")
	s, _ := OpenFileStore(path)
	_ = s.Create(mkUser("u1", "alice", "analyst"))
	// Make the final rename impossible: a directory now sits where the file was.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(mkUser("u2", "bob", "analyst")); err == nil {
		t.Fatal("create must fail when it cannot be saved")
	}
	if _, ok := s.ByUsername("bob"); ok {
		t.Fatal("a user that could not be saved must not exist in memory either")
	}
	if _, err := s.Update("u1", func(u *User) { u.Role = "admin" }); err == nil {
		t.Fatal("update must fail when it cannot be saved")
	}
	if u, _ := s.ByID("u1"); u.Role != "analyst" || u.AttrVersion != 0 {
		t.Fatalf("a failed update must be rolled back: %+v", u)
	}
}

func TestOpenFileStoreRejectsBadFiles(t *testing.T) {
	good := `{"users":[{"id":"u1","username":"alice","password_hash":"x","role":"analyst","department":"soc","clearance":"internal","ai_consent":false,"disabled":false,"attr_version":0}]}`
	cases := map[string]string{
		"not json":           "nope",
		"unknown field":      `{"users":[],"admin":true}`,
		"unknown user field": strings.Replace(good, `"attr_version":0`, `"attr_version":0,"is_root":true`, 1),
		"trailing data":      good + ` {}`,
		"duplicate id":       strings.Replace(good, `]}`, `,`+strings.TrimSuffix(strings.TrimPrefix(good, `{"users":[`), `]}`)+`]}`, 1),
		"invalid role":       strings.Replace(good, `"analyst"`, `"root"`, 1),
		"too big":            `{"users":[],"pad":"` + strings.Repeat("a", MaxUsersFileBytes) + `"}`,
	}
	for name, content := range cases {
		path := filepath.Join(t.TempDir(), "u.json")
		_ = os.WriteFile(path, []byte(content), 0o600)
		if _, err := OpenFileStore(path); err == nil {
			t.Errorf("%s: must be rejected", name)
		}
	}
	path := filepath.Join(t.TempDir(), "u.json")
	_ = os.WriteFile(path, []byte(good), 0o600)
	if s, err := OpenFileStore(path); err != nil || len(s.List()) != 1 {
		t.Fatalf("control case must load: %v", err)
	}
}

func TestStoreConcurrentUse(t *testing.T) {
	s, _ := OpenFileStore(filepath.Join(t.TempDir(), "u.json"))
	h, _ := fast.Hash("correct horse battery")
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			u := User{ID: fmt.Sprintf("u%d", i), Username: fmt.Sprintf("user%02d", i), PasswordHash: h, Role: "analyst", Department: "soc", Clearance: "internal"}
			if err := s.Create(u); err != nil {
				t.Error(err)
				return
			}
			for j := 0; j < 5; j++ {
				_, _ = s.Update(u.ID, func(x *User) { x.AIConsent = !x.AIConsent })
				s.ByUsername(u.Username)
				s.List()
			}
		}(i)
	}
	wg.Wait()
	re, err := OpenFileStore(s.path)
	if err != nil || len(re.List()) != 20 {
		t.Fatalf("persisted file must hold all users: %v %d", err, len(re.List()))
	}
}

func TestThrottle(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	th := NewThrottle(3, time.Minute, 10*time.Minute, 5)
	th.Now = func() time.Time { return now }
	for i := 0; i < 2; i++ {
		th.Fail("a")
	}
	if ok, _ := th.Allow("a"); !ok {
		t.Fatal("below the limit must be allowed")
	}
	th.Fail("a")
	if ok, ra := th.Allow("a"); ok || ra != 10*time.Minute {
		t.Fatalf("must lock for 10 minutes: %v %v", ok, ra)
	}
	if ok, _ := th.Allow("b"); !ok {
		t.Fatal("keys are independent")
	}
	now = now.Add(4 * time.Minute)
	if ok, ra := th.Allow("a"); ok || ra != 6*time.Minute {
		t.Fatalf("remaining lock time: %v %v", ok, ra)
	}
	now = now.Add(7 * time.Minute)
	if ok, _ := th.Allow("a"); !ok {
		t.Fatal("lock must expire")
	}
	th.Fail("a") // counting restarts after a lock
	if ok, _ := th.Allow("a"); !ok {
		t.Fatal("one failure after a lock must not lock again")
	}
	// Failures older than the window do not add up.
	th.Fail("c")
	th.Fail("c")
	now = now.Add(2 * time.Minute)
	th.Fail("c")
	if ok, _ := th.Allow("c"); !ok {
		t.Fatal("failures outside the window must not count")
	}
	th.Reset("c")
	if th.Len() > 3 {
		t.Fatal("reset must forget the key")
	}
}

func TestThrottleMemoryIsBoundedAndConcurrencySafe(t *testing.T) {
	th := NewThrottle(5, time.Minute, time.Minute, 50)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				k := fmt.Sprintf("k%d-%d", g, i)
				th.Allow(k)
				th.Fail(k)
			}
		}(g)
	}
	wg.Wait()
	if th.Len() > 50 {
		t.Fatalf("tracked keys = %d, limit 50", th.Len())
	}
}
