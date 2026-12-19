package gen

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

func TestDeterministic(t *testing.T) {
	var a, b bytes.Buffer
	ta, _ := Generate(&a, Options{Rows: 5000, Seed: 7})
	tb, _ := Generate(&b, Options{Rows: 5000, Seed: 7})
	if !bytes.Equal(a.Bytes(), b.Bytes()) || !reflect.DeepEqual(ta, tb) {
		t.Fatal("same seed must give identical output")
	}
	var c bytes.Buffer
	Generate(&c, Options{Rows: 5000, Seed: 8})
	if bytes.Equal(a.Bytes(), c.Bytes()) {
		t.Fatal("different seed should differ")
	}
}

func TestShapeAndTruth(t *testing.T) {
	var buf bytes.Buffer
	truth, err := Generate(&buf, Options{Rows: 50000, Seed: 42})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(buf.String(), "\n"); got != 50001 { // header + rows
		t.Fatalf("lines=%d", got)
	}
	if len(truth.Attackers) != 12 || len(truth.Decoys) != 13 {
		t.Fatalf("truth %d/%d", len(truth.Attackers), len(truth.Decoys))
	}
	if !strings.HasPrefix(buf.String(), CSVHeader+"\n") {
		t.Fatal("missing header")
	}
}
