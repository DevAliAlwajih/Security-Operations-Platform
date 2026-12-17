// Command useradd creates a platform user. The password comes from the SP_PASSWORD environment variable or the
// first line of standard input; it is never accepted as a command-line flag (visible in process listings).
package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"securityplatform/internal/identity"
)

var clearances = map[string]bool{"public": true, "internal": true, "confidential": true, "restricted": true}

func run(args []string, stdin io.Reader, getenv func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("useradd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	users := fs.String("users", "data/users.json", "user store path")
	name := fs.String("username", "", "username (3-32 chars: a-z 0-9 . _ -)")
	role := fs.String("role", "analyst", "analyst | auditor | admin | viewer")
	dept := fs.String("department", "", "department attribute, e.g. soc")
	clr := fs.String("clearance", "internal", "public | internal | confidential | restricted")
	consent := fs.Bool("ai-consent", false, "subject may send emails to an AI provider")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !clearances[*clr] {
		fmt.Fprintf(stderr, "unknown clearance %q\n", *clr)
		return 2
	}
	password := getenv("SP_PASSWORD")
	if password == "" {
		fmt.Fprintln(stderr, "reading the password from the first line of standard input (it will not be hidden)")
		line, err := bufio.NewReader(io.LimitReader(stdin, 4096)).ReadString('\n')
		if err != nil && line == "" {
			fmt.Fprintln(stderr, "no password given: set SP_PASSWORD or pipe it in")
			return 2
		}
		password = strings.TrimRight(line, "\r\n")
	}
	if err := identity.ValidatePassword(password, strings.ToLower(*name)); err != nil {
		fmt.Fprintln(stderr, "password rejected:", err)
		return 1
	}
	hash, err := identity.Hasher{}.Hash(password)
	if err != nil {
		fmt.Fprintln(stderr, "hashing failed:", err)
		return 1
	}
	idb := make([]byte, 8)
	if _, err := rand.Read(idb); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	u := identity.User{ID: "u-" + hex.EncodeToString(idb), Username: strings.ToLower(*name), PasswordHash: hash,
		Role: *role, Department: *dept, Clearance: *clr, AIConsent: *consent}
	if err := u.Validate(); err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	st, err := identity.OpenFileStore(*users)
	if err != nil {
		fmt.Fprintln(stderr, "cannot open user store:", err)
		return 1
	}
	if err := st.Create(u); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	fmt.Fprintf(stdout, "created user %s (role=%s department=%s clearance=%s)\n", u.Username, u.Role, u.Department, u.Clearance)
	return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdin, os.Getenv, os.Stdout, os.Stderr)) }
