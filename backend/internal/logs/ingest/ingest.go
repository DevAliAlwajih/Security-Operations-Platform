// Package ingest reads JSONL/CSV logs into normalised records, keeping original line numbers.
//
// It is built for hostile input: lines are length-capped (never buffered unbounded), invalid
// UTF-8 / bad JSON / bad IPs / bad timestamps are counted as malformed instead of failing the
// load, and every field is truncated to a fixed maximum.
package ingest

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Record is one normalised log row. Line is the 1-based line number in the original file.
type Record struct {
	Line    int
	TS      time.Time
	IP      string
	User    string
	Event   string
	Method  string
	Path    string
	Status  int
	Message string
}

// Malformed describes a line that could not be turned into a Record.
type Malformed struct {
	Line   int
	Reason string
}

// Options bounds the work done on untrusted input.
type Options struct {
	MaxLineBytes int   // longer lines are skipped as "line_too_long" (default 64 KiB)
	MaxRecords   int   // stop after this many good records (default 1,000,000)
	MaxBytes     int64 // stop reading after this many bytes (default 512 MiB)
	MaxField     int   // per-field truncation length (default 512)
	MaxMalformed int   // malformed details kept (counts are always exact; default 1000)
}

// Result is the outcome of parsing a file.
type Result struct {
	Records       []Record
	Lines         int            // physical lines read
	Blank         int            // blank lines
	Headers       int            // CSV header lines recognised
	MalformedN    int            // exact number of malformed lines
	Malformed     []Malformed    // first MaxMalformed details
	ByReason      map[string]int // exact malformed counts by reason
	Truncated     bool           // a limit stopped the load early
	TruncatedWhy  string
	FieldsClipped int // fields shortened to MaxField
}

func (o *Options) defaults() {
	if o.MaxLineBytes <= 0 {
		o.MaxLineBytes = 64 << 10
	}
	if o.MaxRecords <= 0 {
		o.MaxRecords = 1_000_000
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = 512 << 20
	}
	if o.MaxField <= 0 {
		o.MaxField = 512
	}
	if o.MaxMalformed <= 0 {
		o.MaxMalformed = 1000
	}
}

var defaultCols = []string{"ts", "ip", "user", "event", "method", "path", "status", "message"}

// Parse reads r line by line. It only returns an error for I/O failures of r itself.
func Parse(r io.Reader, opt Options) (*Result, error) {
	opt.defaults()
	res := &Result{ByReason: map[string]int{}}
	br := bufio.NewReaderSize(r, opt.MaxLineBytes+2)
	cols := defaultCols
	var read int64

	bad := func(line int, reason string) {
		res.MalformedN++
		res.ByReason[reason]++
		if len(res.Malformed) < opt.MaxMalformed {
			res.Malformed = append(res.Malformed, Malformed{Line: line, Reason: reason})
		}
	}

	for {
		chunk, err := br.ReadSlice('\n')
		tooLong := false
		if errors.Is(err, bufio.ErrBufferFull) {
			// Oversized line: drain until newline without keeping the data.
			tooLong = true
			read += int64(len(chunk))
			for {
				c, e := br.ReadSlice('\n')
				read += int64(len(c))
				if e == nil || errors.Is(e, io.EOF) {
					err = e
					break
				}
				if !errors.Is(e, bufio.ErrBufferFull) {
					return res, e
				}
			}
		} else if err != nil && !errors.Is(err, io.EOF) {
			return res, err
		} else {
			read += int64(len(chunk))
		}
		if len(chunk) == 0 && errors.Is(err, io.EOF) && !tooLong {
			break
		}
		res.Lines++
		line := res.Lines

		if tooLong {
			bad(line, "line_too_long")
		} else {
			text := strings.TrimRight(string(chunk), "\r\n")
			switch {
			case strings.TrimSpace(text) == "":
				res.Blank++
			case !utf8.ValidString(text):
				bad(line, "invalid_utf8")
			default:
				if h, ok := headerCols(text); ok {
					cols = h
					res.Headers++
				} else if rec, reason := parseLine(text, cols, line, &opt, res); reason != "" {
					bad(line, reason)
				} else {
					res.Records = append(res.Records, rec)
					if len(res.Records) >= opt.MaxRecords {
						res.Truncated, res.TruncatedWhy = true, "max_records"
						return res, nil
					}
				}
			}
		}
		if read >= opt.MaxBytes {
			res.Truncated, res.TruncatedWhy = true, "max_bytes"
			return res, nil
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return res, nil
}

// headerCols recognises a CSV header line (first column "ts"/"timestamp") and returns its columns.
func headerCols(text string) ([]string, bool) {
	if strings.HasPrefix(text, "{") {
		return nil, false
	}
	f, err := csv.NewReader(strings.NewReader(text)).Read()
	if err != nil || len(f) < 2 {
		return nil, false
	}
	first := strings.ToLower(strings.TrimSpace(f[0]))
	if first != "ts" && first != "timestamp" && first != "time" {
		return nil, false
	}
	out := make([]string, len(f))
	for i, c := range f {
		out[i] = canon(strings.ToLower(strings.TrimSpace(c)))
	}
	return out, true
}

func canon(k string) string {
	switch k {
	case "timestamp", "time", "@timestamp":
		return "ts"
	case "src_ip", "remote_addr", "client_ip", "ip_address":
		return "ip"
	case "username", "account":
		return "user"
	case "action", "type":
		return "event"
	case "url", "endpoint", "uri":
		return "path"
	case "code", "status_code":
		return "status"
	case "msg":
		return "message"
	}
	return k
}

func parseLine(text string, cols []string, line int, o *Options, res *Result) (Record, string) {
	fields := map[string]string{}
	if strings.HasPrefix(strings.TrimSpace(text), "{") {
		var m map[string]any
		dec := json.NewDecoder(strings.NewReader(text))
		if err := dec.Decode(&m); err != nil {
			return Record{}, "bad_json"
		}
		if dec.More() {
			return Record{}, "bad_json"
		}
		for k, v := range m {
			switch t := v.(type) {
			case string:
				fields[canon(strings.ToLower(k))] = t
			case float64:
				fields[canon(strings.ToLower(k))] = strconv.FormatFloat(t, 'f', -1, 64)
			}
		}
	} else {
		cr := csv.NewReader(strings.NewReader(text))
		cr.FieldsPerRecord = -1
		cr.LazyQuotes = true
		f, err := cr.Read()
		if err != nil {
			return Record{}, "bad_csv"
		}
		if len(f) != len(cols) {
			return Record{}, "bad_csv"
		}
		for i, c := range cols {
			fields[c] = f[i]
		}
	}

	clip := func(s string) string {
		s = strings.TrimSpace(s)
		if len(s) > o.MaxField {
			res.FieldsClipped++
			s = strings.ToValidUTF8(s[:o.MaxField], "")
		}
		return s
	}
	ts, ok := parseTime(fields["ts"])
	if !ok {
		return Record{}, "bad_timestamp"
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(fields["ip"]))
	if err != nil {
		return Record{}, "bad_ip"
	}
	status := 0
	if s := strings.TrimSpace(fields["status"]); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || n > 999 {
			return Record{}, "bad_status"
		}
		status = n
	}
	return Record{
		Line:    line,
		TS:      ts,
		IP:      addr.Unmap().String(),
		User:    clip(fields["user"]),
		Event:   strings.ToLower(clip(fields["event"])),
		Method:  strings.ToUpper(clip(fields["method"])),
		Path:    clip(fields["path"]),
		Status:  status,
		Message: clip(fields["message"]),
	}, ""
}

var timeLayouts = []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05", "2006-01-02T15:04:05"}

func parseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, l := range timeLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t.UTC(), true
		}
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 && n < 4_102_444_800 { // < year 2100
		return time.Unix(n, 0).UTC(), true
	}
	return time.Time{}, false
}
