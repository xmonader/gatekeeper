package pgstore_test

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// baseDSN connects to an administrative database of the server the tests
// use. skipReason is non-empty when no server is available.
var (
	baseDSN    string
	skipReason string
)

// TestMain uses the server named by GATEKEEPER_PG_DSN when set (the role
// needs CREATEDB). Otherwise it starts a throwaway cluster in a temp
// directory that listens on a unix socket only, and removes it afterwards.
// It never touches other PostgreSQL clusters on the machine.
func TestMain(m *testing.M) {
	code, err := run(m)
	if err != nil {
		fmt.Fprintln(os.Stderr, "pgstore tests:", err)
		code = 1
	}
	os.Exit(code)
}

func run(m *testing.M) (int, error) {
	if dsn := os.Getenv("GATEKEEPER_PG_DSN"); dsn != "" {
		baseDSN = dsn
		return m.Run(), nil
	}
	bin := findPGBin()
	if bin == "" {
		skipReason = "PostgreSQL server binaries (initdb, pg_ctl) not found and GATEKEEPER_PG_DSN is unset; skipping pgstore tests"
		fmt.Fprintln(os.Stderr, "pgstore tests:", skipReason)
		return m.Run(), nil
	}
	dir, err := os.MkdirTemp("", "gkpg")
	if err != nil {
		return 0, err
	}
	defer os.RemoveAll(dir)
	data := filepath.Join(dir, "data")
	if out, err := exec.Command(filepath.Join(bin, "initdb"), "-D", data, "-U", "postgres",
		"-A", "trust", "-E", "UTF8", "--no-sync").CombinedOutput(); err != nil {
		return 0, fmt.Errorf("initdb: %v\n%s", err, out)
	}
	opts := strings.Join([]string{
		"-c listen_addresses=''",
		"-c unix_socket_directories=" + dir,
		"-c fsync=off", "-c synchronous_commit=off", "-c full_page_writes=off",
		"-c max_connections=300",
	}, " ")
	ctl := filepath.Join(bin, "pg_ctl")
	if out, err := exec.Command(ctl, "-D", data, "-o", opts, "-l", filepath.Join(dir, "server.log"),
		"-w", "-t", "60", "start").CombinedOutput(); err != nil {
		log, _ := os.ReadFile(filepath.Join(dir, "server.log"))
		return 0, fmt.Errorf("pg_ctl start: %v\n%s\n%s", err, out, log)
	}
	defer func() {
		if out, err := exec.Command(ctl, "-D", data, "-m", "immediate", "-w", "stop").CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "pgstore tests: pg_ctl stop: %v\n%s\n", err, out)
		}
	}()
	baseDSN = fmt.Sprintf("host=%s user=postgres dbname=postgres", dir)
	return m.Run(), nil
}

// findPGBin returns the directory holding initdb and pg_ctl, or "".
func findPGBin() string {
	if p, err := exec.LookPath("initdb"); err == nil {
		if _, err := exec.LookPath("pg_ctl"); err == nil {
			return filepath.Dir(p)
		}
	}
	matches, _ := filepath.Glob("/usr/lib/postgresql/*/bin")
	for i := len(matches) - 1; i >= 0; i-- { // newest last
		if _, err := os.Stat(filepath.Join(matches[i], "initdb")); err == nil {
			if _, err := os.Stat(filepath.Join(matches[i], "pg_ctl")); err == nil {
				return matches[i]
			}
		}
	}
	return ""
}

// withDB returns baseDSN pointed at database name.
func withDB(name string) string {
	if strings.Contains(baseDSN, "://") {
		u, err := url.Parse(baseDSN)
		if err != nil {
			panic(err)
		}
		u.Path = "/" + name
		return u.String()
	}
	return baseDSN + " dbname=" + name // later keys win
}

var dbCounter atomic.Int64

// adminDB opens a connection pool on the administrative database.
func adminDB(t testing.TB) *sql.DB {
	t.Helper()
	cfg, err := pgx.ParseConfig(baseDSN)
	if err != nil {
		t.Fatal(err)
	}
	db := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { db.Close() })
	return db
}

// newDatabase creates an empty database private to the test and returns
// its DSN. The database is dropped when the test ends.
func newDatabase(t testing.TB) string {
	t.Helper()
	if skipReason != "" {
		t.Skip(skipReason)
	}
	name := fmt.Sprintf("gk_%d_%d", os.Getpid(), dbCounter.Add(1))
	admin := adminDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if _, err := admin.ExecContext(ctx, `CREATE DATABASE `+name); err != nil {
		t.Fatalf("create database: %v", err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(context.Background(), `DROP DATABASE `+name+` WITH (FORCE)`); err != nil {
			t.Errorf("drop database %s: %v", name, err)
		}
	})
	return withDB(name)
}
