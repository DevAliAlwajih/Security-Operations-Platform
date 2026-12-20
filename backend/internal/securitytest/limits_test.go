package securitytest

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"securityplatform/internal/logs/quota"
	"securityplatform/internal/testkit"
)

// Size and count limits hold at the assembled-platform level, and rejected
// work never reaches a provider.
func TestLimitsAcrossModules(t *testing.T) {
	p := newPlatform(t, nil)
	alice := p.env.As("alice")

	// 21 files: over the batch cap (handler and deny-batch-over-limit agree).
	if code, _ := submitBatch(t, alice, "", 21, cleanEML); code != 400 {
		t.Errorf("21-file batch: %d, want 400", code)
	}
	// Exactly 20 is accepted.
	if code, id := submitBatch(t, alice, "", 20, cleanEML); code != 202 {
		t.Errorf("20-file batch: %d, want 202", code)
	} else {
		waitBatch(t, alice, id)
	}
	// Oversized single email (>20KiB) and oversized JSON body (>64KiB).
	big := strings.Repeat("A", 21<<10)
	if rec := alice.Do("POST", "/api/email/analyze", map[string]string{"email": big}, nil); rec.Code != 413 {
		t.Errorf("oversized email: %d, want 413", rec.Code)
	}
	// Oversized log upload (> module MaxUpload of 4MiB in this platform).
	huge := make([]byte, (4<<20)+1)
	for i := range huge {
		huge[i] = 'x'
	}
	if code, _ := uploadLogs(t, alice, huge, "?sensitivity=internal"); code != 413 {
		t.Errorf("oversized log upload: %d, want 413", code)
	}
	// Oversized ask body (>128KiB JSON cap).
	_, dsID := uploadLogs(t, alice, sampleLogs(""), "?sensitivity=internal")
	rec := alice.Do("POST", "/api/logs/"+dsID+"/ask",
		map[string]string{"question": strings.Repeat("q", 200<<10)}, nil)
	if rec.Code != 413 {
		t.Errorf("oversized ask body: %d, want 413", rec.Code)
	}
	// Empty and garbage uploads are rejected or accounted, never fatal.
	if code, _ := uploadLogs(t, alice, nil, "?sensitivity=internal"); code != 400 {
		t.Errorf("empty upload: %d, want 400", code)
	}
	garbage := []byte("\x00\xff\xfe not json at all\n{\"broken\":\n" + strings.Repeat("z", 100000) + "\n")
	code, gid := uploadLogs(t, alice, garbage, "?sensitivity=internal")
	if code != 200 || gid == "" {
		t.Errorf("garbage upload: %d, want 200 with malformed accounting", code)
	}
	// Unknown ids are 404 for everyone, including admin (no existence oracle
	// beyond what authorization already reveals).
	carol := p.env.As("carol")
	for _, c := range []*testkit.Client{alice, carol} {
		if rec := c.Do("POST", "/api/logs/nope/ask", map[string]string{"question": "q"}, nil); rec.Code != 404 {
			t.Errorf("unknown dataset ask: %d, want 404", rec.Code)
		}
		if rec := c.Do("GET", "/api/email/batches/nope/results", nil, nil); rec.Code != 404 {
			t.Errorf("unknown batch results: %d, want 404", rec.Code)
		}
	}
}

// Concurrent users hammering every module at once: the shared AI quota is a
// hard cap, batch results stay with their owners, and nothing races
// (run under -race).
func TestConcurrentUsersRespectQuotaAndOwnership(t *testing.T) {
	q := quota.New(quota.Limits{MaxCalls: 4, MaxTokens: 10_000_000, UserCalls: 4, UserTokens: 10_000_000, Window: time.Hour})
	p := newPlatform(t, q)
	alice := p.env.As("alice")
	_, dsID := uploadLogs(t, alice, sampleLogs(""), "?sensitivity=internal")

	// 12 concurrent asks with distinct questions against a 4-call quota.
	// Some answers come from the provider, the rest must degrade to the
	// offline translator — never exceed the cap, never 500.
	suffixes := []string{"please", "now", "today", "quickly", "exactly", "carefully",
		"first", "again", "here", "there", "soon", "right away"}
	codes := make([]int, len(suffixes))
	var wg sync.WaitGroup
	for i, s := range suffixes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := fmt.Sprintf("Which IPs had 5+ failed logins and then hit an admin endpoint within 10 minutes %s?", s)
			codes[i] = alice.Do("POST", "/api/logs/"+dsID+"/ask", map[string]string{"question": q}, nil).Code
		}()
	}
	wg.Wait()
	for i, code := range codes {
		if code != 200 {
			t.Errorf("concurrent ask %d: %d, want 200 (AI or offline)", i, code)
		}
	}
	if hits := p.provider.hits(); hits > 4 {
		t.Fatalf("provider hits %d exceed shared quota of 4", hits)
	}
	if st := q.Stats(); st.Calls > 4 {
		t.Fatalf("quota calls %d exceed cap 4", st.Calls)
	}

	// Three users submit batches concurrently; each reads only their own.
	users := map[string]*testkit.Client{"alice": alice, "ninaa": p.env.As("ninaa"), "carol": p.env.As("carol")}
	ids := map[string]string{}
	var mu sync.Mutex
	for name, c := range users {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, id := submitBatch(t, c, "", 2, phishEML)
			if code != 202 {
				t.Errorf("%s concurrent batch: %d", name, code)
				return
			}
			mu.Lock()
			ids[name] = id
			mu.Unlock()
		}()
	}
	wg.Wait()
	if len(ids) != 3 {
		t.Fatalf("batch ids: %v", ids)
	}
	for owner, id := range ids {
		waitBatch(t, users[owner], id)
		for other, c := range users {
			if other == owner || other == "carol" {
				continue // admin may view results
			}
			if rec := c.Do("GET", "/api/email/batches/"+id+"/results", nil, nil); rec.Code != 403 {
				t.Errorf("%s reading %s's batch under concurrency: %d, want 403", other, owner, rec.Code)
			}
		}
	}

	// Concurrent log uploads: the load semaphore may shed load with 429,
	// but every accepted upload is a distinct dataset owned by its uploader.
	uploadCodes := make([]int, 6)
	uploadIDs := make([]string, 6)
	for i := range uploadCodes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			uploadCodes[i], uploadIDs[i] = uploadLogs(t, alice, sampleLogs(""), "?sensitivity=internal")
		}()
	}
	wg.Wait()
	seen := map[string]bool{}
	for i, code := range uploadCodes {
		if code != 200 && code != 429 {
			t.Errorf("concurrent upload %d: %d, want 200 or 429", i, code)
		}
		if code == 200 {
			if seen[uploadIDs[i]] {
				t.Errorf("duplicate dataset id %s", uploadIDs[i])
			}
			seen[uploadIDs[i]] = true
		}
	}
	rec := alice.Do("GET", "/api/logs", nil, nil)
	var list struct {
		Datasets []struct {
			ID string `json:"id"`
		} `json:"datasets"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Datasets) < len(seen) {
		t.Errorf("alice listing has %d datasets, want at least %d", len(list.Datasets), len(seen))
	}
}
