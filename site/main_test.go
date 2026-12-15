package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

func testRewriter() *rewriter {
	fsys := fstest.MapFS{
		"README.md":                 {Data: []byte("# x")},
		"docs/README.md":            {Data: []byte("# x")},
		"docs/user-guide.md":        {Data: []byte("# x")},
		"docs/tutorials/rbac.md":    {Data: []byte("# x")},
		"docs/code/rbac/main.go":    {Data: []byte("package main")},
		"docs/code/delegation/x.go": {Data: []byte("package main")},
		"approval.go":               {Data: []byte("package gk")},
	}
	return &rewriter{fsys: fsys, pages: pages}
}

func TestRewriteLink(t *testing.T) {
	const gh = "https://github.com/xmonader/gatekeeper/"
	cases := []struct {
		name, src, dest, want string
	}{
		{"sibling page", "docs/README.md", "user-guide.md", "user-guide.html"},
		{"page in subdirectory", "docs/README.md", "tutorials/rbac.md", "tutorials/rbac.html"},
		{"parent directory page", "docs/tutorials/rbac.md", "../user-guide.md", "../user-guide.html"},
		{"readme becomes reference", "docs/README.md", "../README.md", "reference.html"},
		{"readme to docs index", "README.md", "docs/README.md", "index.html"},
		{"fragment preserved", "docs/README.md", "../README.md#quick-start", "reference.html#quick-start"},
		{"fragment on repo root page", "docs/user-guide.md", "README.md#start-here", "../docs/index.html#start-here"[len("../docs/"):]},
		{"same page fragment untouched", "docs/README.md", "#intro", "#intro"},
		{"external untouched", "docs/README.md", "https://example.org/a.md", "https://example.org/a.md"},
		{"mailto untouched", "docs/README.md", "mailto:a@b.c", "mailto:a@b.c"},
		{"directory", "docs/README.md", "code/", gh + "tree/main/docs/code"},
		{"nested directory", "docs/tutorials/rbac.md", "../code/rbac", gh + "tree/main/docs/code/rbac"},
		{"source file", "docs/tutorials/rbac.md", "../code/rbac/main.go", gh + "blob/main/docs/code/rbac/main.go"},
		{"file with fragment", "README.md", "approval.go#L10", gh + "blob/main/approval.go#L10"},
		{"repo root directory", "docs/README.md", "..", gh + "tree/main"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := testRewriter().rewrite(c.dest, c.src)
			if err != nil {
				t.Fatalf("rewrite(%q, %q): %v", c.dest, c.src, err)
			}
			if got != c.want {
				t.Errorf("rewrite(%q, %q) = %q, want %q", c.dest, c.src, got, c.want)
			}
		})
	}
}

func TestRewriteLinkErrors(t *testing.T) {
	cases := []struct{ name, src, dest, wantErr string }{
		{"missing file", "docs/README.md", "nope.md", "does not exist"},
		{"missing directory", "docs/README.md", "missing/", "does not exist"},
		{"missing with fragment", "docs/README.md", "gone.md#x", "does not exist"},
		{"escapes repository", "README.md", "../outside.md", "leaves the repository"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := testRewriter().rewrite(c.dest, c.src)
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("rewrite(%q, %q) error = %v, want containing %q", c.dest, c.src, err, c.wantErr)
			}
		})
	}
}

func TestGithubSlug(t *testing.T) {
	cases := map[string]string{
		"Quick start":                 "quick-start",
		"What's new? (v2)":            "whats-new-v2",
		"Backends and operations":     "backends-and-operations",
		"snake_case and kebab-case":   "snake_case-and-kebab-case",
		"Check `Manager.Can` results": "check-managercan-results",
	}
	for in, want := range cases {
		if got := githubSlug(in); got != want {
			t.Errorf("githubSlug(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDuplicateHeadingsGetSuffix(t *testing.T) {
	rw := testRewriter()
	data, err := renderPage(rw, page{Src: "README.md", Out: "docs/reference.html"}, []byte("# T\n\n## Setup\n\n## Setup\n"))
	if err != nil {
		t.Fatal(err)
	}
	html := string(data.Content)
	if !strings.Contains(html, `id="setup"`) || !strings.Contains(html, `id="setup-1"`) {
		t.Errorf("want ids setup and setup-1 in:\n%s", html)
	}
}

func TestTablesAreWrapped(t *testing.T) {
	src := []byte("# T\n\n| a | b |\n|---|---|\n| 1 | 2 |\n")
	data, err := renderPage(testRewriter(), page{Src: "README.md", Out: "docs/reference.html"}, src)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data.Content), `<div class="table-scroll"><table>`) {
		t.Errorf("table not wrapped: %s", data.Content)
	}
}

func TestRelPath(t *testing.T) {
	cases := []struct{ from, to, want string }{
		{"docs/index.html", "docs/reference.html", "reference.html"},
		{"docs/tutorials/rbac.html", "docs/index.html", "../index.html"},
		{"docs/index.html", "docs/tutorials/rbac.html", "tutorials/rbac.html"},
		{"docs/tutorials/a.html", "docs/tutorials/b.html", "b.html"},
		{"index.html", "docs/index.html", "docs/index.html"},
	}
	for _, c := range cases {
		if got := relPath(c.from, c.to); got != c.want {
			t.Errorf("relPath(%q, %q) = %q, want %q", c.from, c.to, got, c.want)
		}
	}
}

func TestCheckOutDir(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "repo")
	siteDir := filepath.Join(root, "site")
	mustMkdir(t, siteDir)

	unowned := filepath.Join(base, "unowned")
	mustMkdir(t, unowned)
	mustWrite(t, filepath.Join(unowned, "precious.txt"))

	owned := filepath.Join(base, "owned")
	mustMkdir(t, owned)
	mustWrite(t, filepath.Join(owned, "a.html"))
	mustWrite(t, filepath.Join(owned, marker))

	empty := filepath.Join(base, "empty")
	mustMkdir(t, empty)

	file := filepath.Join(base, "file")
	mustWrite(t, file)

	cases := []struct {
		name    string
		out     string
		wantErr string
	}{
		{"same as root", root, "is or contains"},
		{"ancestor of root", base, "is or contains"},
		{"filesystem root", string(filepath.Separator), "filesystem root"},
		{"non-empty unowned", unowned, "not created by this tool"},
		{"regular file", file, "not a directory"},
		{"missing directory", filepath.Join(base, "new"), ""},
		{"empty directory", empty, ""},
		{"previously generated", owned, ""},
		{"inside root", filepath.Join(root, "_site"), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := checkOutDir(c.out, root, siteDir)
			if c.wantErr == "" {
				if err != nil {
					t.Fatalf("checkOutDir(%q) = %v, want nil", c.out, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("checkOutDir(%q) = %v, want error containing %q", c.out, err, c.wantErr)
			}
		})
	}
}

func TestCheckOutDirRefusesSymlinkToRoot(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "repo")
	mustMkdir(t, root)
	link := filepath.Join(base, "link")
	if err := os.Symlink(root, link); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if err := checkOutDir(link, root); err == nil {
		t.Fatal("checkOutDir accepted a symlink to the repository root")
	}
}

func TestCheckLinks(t *testing.T) {
	cases := []struct {
		name    string
		files   map[string]string
		wantErr string
	}{
		{"all good", map[string]string{
			"index.html":  `<a href="docs/a.html#top">x</a><link href="style.css">`,
			"docs/a.html": `<h2 id="top">T</h2><a href="#top">self</a><a href="../index.html">home</a>`,
			"style.css":   "",
		}, ""},
		{"broken fragment in other page", map[string]string{
			"index.html":  `<a href="docs/a.html#missing">x</a>`,
			"docs/a.html": `<h2 id="top">T</h2>`,
		}, `no element with id "missing"`},
		{"broken same-page fragment", map[string]string{
			"index.html": `<h2 id="a">A</h2><a href="#b">x</a>`,
		}, `no element with id "b"`},
		{"missing file", map[string]string{
			"index.html": `<a href="docs/gone.html">x</a>`,
		}, "not found in output"},
		{"missing stylesheet", map[string]string{
			"index.html": `<link rel="stylesheet" href="style.css">`,
		}, "not found in output"},
		{"external ignored", map[string]string{
			"index.html": `<a href="https://example.org/x#y">x</a>`,
		}, ""},
		{"directory link needs index", map[string]string{
			"index.html":  `<a href="docs/">x</a>`,
			"docs/a.html": "",
		}, "not found in output"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			out := t.TempDir()
			for name, content := range c.files {
				p := filepath.Join(out, filepath.FromSlash(name))
				mustMkdir(t, filepath.Dir(p))
				if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			err := checkLinks(out)
			if c.wantErr == "" {
				if err != nil {
					t.Fatalf("checkLinks = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("checkLinks = %v, want error containing %q", err, c.wantErr)
			}
		})
	}
}

// TestBuildRepository builds the real repository docs end to end using a
// temporary site directory with a placeholder landing page.
func TestBuildRepository(t *testing.T) {
	siteDir := t.TempDir()
	if err := os.CopyFS(filepath.Join(siteDir, "templates"), os.DirFS("templates")); err != nil {
		t.Fatal(err)
	}
	mustMkdir(t, filepath.Join(siteDir, "static"))
	landing := `<!DOCTYPE html><a href="docs/index.html">docs</a><link href="style.css">`
	mustWriteString(t, filepath.Join(siteDir, "static", "index.html"), landing)
	mustWriteString(t, filepath.Join(siteDir, "static", "style.css"), "")

	out := filepath.Join(t.TempDir(), "out")
	if err := build(siteDir, "..", out); err != nil {
		t.Fatalf("build: %v", err)
	}
	for _, p := range pages {
		if _, err := os.Stat(filepath.Join(out, filepath.FromSlash(p.Out))); err != nil {
			t.Errorf("missing output %s: %v", p.Out, err)
		}
	}
	if err := build(siteDir, "..", out); err != nil {
		t.Fatalf("second build into generated directory: %v", err)
	}
}

func TestBuildFailsWithoutLandingPage(t *testing.T) {
	siteDir := t.TempDir()
	mustMkdir(t, filepath.Join(siteDir, "static"))
	err := build(siteDir, "..", filepath.Join(t.TempDir(), "out"))
	if err == nil || !strings.Contains(err.Error(), "landing page missing") {
		t.Fatalf("build = %v, want landing page error", err)
	}
}

func mustMkdir(t *testing.T, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustWrite(t *testing.T, name string) { t.Helper(); mustWriteString(t, name, "x") }

func mustWriteString(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}
