// Command gen writes a deterministic synthetic log dataset.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"securityplatform/internal/logs/gen"
)

func main() {
	n := flag.Int("n", 50000, "number of rows")
	seed := flag.Int64("seed", 42, "random seed")
	out := flag.String("out", "data/sample.log", "output file")
	flag.Parse()
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	f, err := os.Create(*out)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()
	truth, err := gen.Generate(f, gen.Options{Rows: *n, Seed: *seed})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s (%d rows); planted attackers=%d decoys=%d\n", *out, *n, len(truth.Attackers), len(truth.Decoys))
}
