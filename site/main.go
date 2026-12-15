// Command site builds the Gatekeeper GitHub Pages site from the repository
// markdown, a hand-written landing page and a static asset directory.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"html/template"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/text"
)

const (
	repoURL    = "https://github.com/xmonader/gatekeeper"
	repoBranch = "main"
	siteName   = "gatekeeper"
	// marker is written into an output directory so a later build knows it
	// created the directory and may empty it.
	marker = ".gatekeeper-site-output"
)

// page maps a markdown source (slash-separated, relative to the repository
// root) to its output file (relative to the output root) and nav label.
type page struct {
	Src, Out, Label string
}

// pages is listed in navigation order.
var pages = []page{
	{"docs/README.md", "docs/index.html", "Documentation home"},
	{"docs/user-guide.md", "docs/user-guide.html", "User guide"},
	{"docs/backends-and-operations.md", "docs/backends-and-operations.html", "Backends and operations"},
	{"docs/tutorials/rbac.md", "docs/tutorials/rbac.html", "Tutorial: roles and rules"},
	{"docs/tutorials/delegation-approval.md", "docs/tutorials/delegation-approval.html", "Tutorial: delegation and approval"},
	{"README.md", "docs/reference.html", "Reference"},
}

type navItem struct {
	Label, Href string
	Current     bool
}

type tocItem struct {
	Text, ID string
}

type pageData struct {
	Title, Description, Root string
	Content                  template.HTML
	Nav                      []navItem
	TOC                      []tocItem
	RepoURL                  string
	SiteName                 string
}

func main() {
	root := flag.String("root", "..", "repository root")
	out := flag.String("out", "../_site", "output directory")
	siteDir := flag.String("site", ".", "directory holding templates/ and static/")
	flag.Parse()
	if err := build(*siteDir, *root, *out); err != nil {
		fmt.Fprintln(os.Stderr, "site:", err)
		os.Exit(1)
	}
}

// build renders everything in memory first so a failure leaves the previous
// output untouched, then replaces the output directory and checks its links.
func build(siteDir, root, out string) error {
	if err := checkOutDir(out, root, siteDir); err != nil {
		return err
	}
	staticDir := filepath.Join(siteDir, "static")
	if _, err := os.Stat(filepath.Join(staticDir, "index.html")); err != nil {
		return fmt.Errorf("landing page missing: %w (static/index.html must be supplied)", err)
	}
	rendered, err := renderAll(siteDir, root)
	if err != nil {
		return err
	}
	if err := prepareOutDir(out); err != nil {
		return err
	}
	if err := os.CopyFS(out, os.DirFS(staticDir)); err != nil {
		return fmt.Errorf("copy static files: %w", err)
	}
	if err := writePages(out, rendered); err != nil {
		return err
	}
	return checkLinks(out)
}

func renderAll(siteDir, root string) (map[string][]byte, error) {
	tmpl, err := template.ParseFiles(filepath.Join(siteDir, "templates", "doc.html"))
	if err != nil {
		return nil, fmt.Errorf("parse template: %w", err)
	}
	rw := &rewriter{fsys: os.DirFS(root), pages: pages}
	rendered := make(map[string][]byte, len(pages))
	for _, p := range pages {
		src, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(p.Src)))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", p.Src, err)
		}
		data, err := renderPage(rw, p, src)
		if err != nil {
			return nil, fmt.Errorf("render %s: %w", p.Src, err)
		}
		var buf bytes.Buffer
		if err := tmpl.Execute(&buf, data); err != nil {
			return nil, fmt.Errorf("execute template for %s: %w", p.Src, err)
		}
		rendered[p.Out] = buf.Bytes()
	}
	return rendered, nil
}

func writePages(out string, rendered map[string][]byte) error {
	for name, content := range rendered {
		dst := filepath.Join(out, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return fmt.Errorf("create directory for %s: %w", name, err)
		}
		if err := os.WriteFile(dst, content, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	return nil
}

// renderPage converts one markdown source into template data.
func renderPage(rw *rewriter, p page, src []byte) (pageData, error) {
	md := goldmark.New(goldmark.WithExtensions(extension.GFM))
	reader := text.NewReader(src)
	doc := md.Parser().Parse(reader, parser.WithContext(parser.NewContext()))
	toc := assignHeadingIDs(doc, src)
	if err := rw.rewriteLinks(doc, p.Src); err != nil {
		return pageData{}, err
	}
	var buf bytes.Buffer
	if err := md.Renderer().Render(&buf, src, doc); err != nil {
		return pageData{}, fmt.Errorf("render markdown: %w", err)
	}
	title := firstHeadingText(doc, src, 1)
	if title == "" {
		title = p.Label
	}
	return pageData{
		Title:       title,
		Description: describe(doc, src),
		Root:        rootPrefix(p.Out),
		Content:     template.HTML(wrapTables(buf.String())),
		Nav:         navFor(p),
		TOC:         toc,
		RepoURL:     repoURL,
		SiteName:    siteName,
	}, nil
}

// rootPrefix returns the relative path from an output file to the output root.
func rootPrefix(out string) string {
	depth := strings.Count(out, "/")
	return strings.Repeat("../", depth)
}

func navFor(current page) []navItem {
	items := make([]navItem, 0, len(pages))
	for _, p := range pages {
		items = append(items, navItem{Label: p.Label, Href: relPath(current.Out, p.Out), Current: p.Out == current.Out})
	}
	return items
}

// relPath returns the relative URL from the file `from` to the file `to`,
// both slash-separated paths relative to the same root.
func relPath(from, to string) string {
	f := splitDir(from)
	t := splitDir(to)
	i := 0
	for i < len(f) && i < len(t) && f[i] == t[i] {
		i++
	}
	rest := strings.Join(t[i:], "/")
	if rest != "" {
		rest += "/"
	}
	return strings.Repeat("../", len(f)-i) + rest + path.Base(to)
}

// splitDir returns the directory components of a slash-separated file path.
func splitDir(file string) []string {
	dir := path.Dir(file)
	if dir == "." {
		return nil
	}
	return strings.Split(dir, "/")
}

func wrapTables(h string) string {
	h = strings.ReplaceAll(h, "<table>", `<div class="table-scroll"><table>`)
	return strings.ReplaceAll(h, "</table>", "</table></div>")
}

// assignHeadingIDs gives every heading a GitHub-style anchor and returns the
// level 2 headings for the table of contents.
func assignHeadingIDs(doc ast.Node, src []byte) []tocItem {
	seen := map[string]int{}
	var toc []tocItem
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		h, ok := n.(*ast.Heading)
		if !ok || !entering {
			return ast.WalkContinue, nil
		}
		label := plainText(h, src)
		id := uniqueSlug(seen, githubSlug(label))
		if id != "" {
			h.SetAttributeString("id", []byte(id))
		}
		if h.Level == 2 && id != "" {
			toc = append(toc, tocItem{Text: label, ID: id})
		}
		return ast.WalkContinue, nil
	})
	return toc
}

// githubSlug mimics GitHub's anchor generation: lowercase, drop everything
// except letters, digits, spaces, hyphens and underscores, spaces to hyphens.
func githubSlug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r == ' ':
			b.WriteByte('-')
		case r == '-' || r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

// uniqueSlug appends -1, -2, ... to repeated slugs the way GitHub does.
func uniqueSlug(seen map[string]int, slug string) string {
	if slug == "" {
		return ""
	}
	n, dup := seen[slug]
	seen[slug] = n + 1
	if !dup {
		return slug
	}
	return uniqueSlug(seen, fmt.Sprintf("%s-%d", slug, n))
}

// plainText concatenates the text of all descendants of n.
func plainText(n ast.Node, src []byte) string {
	var b strings.Builder
	_ = ast.Walk(n, func(c ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch t := c.(type) {
		case *ast.Text:
			b.Write(t.Segment.Value(src))
			if t.SoftLineBreak() || t.HardLineBreak() {
				b.WriteByte(' ')
			}
		case *ast.String:
			b.Write(t.Value)
		}
		return ast.WalkContinue, nil
	})
	return b.String()
}

func firstHeadingText(doc ast.Node, src []byte, level int) string {
	for c := doc.FirstChild(); c != nil; c = c.NextSibling() {
		if h, ok := c.(*ast.Heading); ok && h.Level == level {
			return plainText(h, src)
		}
	}
	return ""
}

// describe returns the first paragraph, shortened for a meta description.
func describe(doc ast.Node, src []byte) string {
	for c := doc.FirstChild(); c != nil; c = c.NextSibling() {
		if _, ok := c.(*ast.Paragraph); ok {
			return truncate(plainText(c, src), 160)
		}
	}
	return ""
}

func truncate(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	cut := string(r[:max])
	if i := strings.LastIndexByte(cut, ' '); i > 0 {
		cut = cut[:i]
	}
	return strings.TrimRight(cut, " ,.;:") + "..."
}

// rewriter turns links in markdown sources into links valid on the site.
type rewriter struct {
	fsys  fs.FS
	pages []page
}

func (rw *rewriter) rewriteLinks(doc ast.Node, srcPath string) error {
	return ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch l := n.(type) {
		case *ast.Link:
			dest, err := rw.rewrite(string(l.Destination), srcPath)
			if err != nil {
				return ast.WalkStop, err
			}
			l.Destination = []byte(dest)
		case *ast.Image:
			dest, err := rw.rewrite(string(l.Destination), srcPath)
			if err != nil {
				return ast.WalkStop, err
			}
			l.Destination = []byte(dest)
		}
		return ast.WalkContinue, nil
	})
}

// rewrite maps one link destination found in srcPath. External links and
// pure fragments are returned unchanged.
func (rw *rewriter) rewrite(dest, srcPath string) (string, error) {
	u, err := url.Parse(dest)
	if err != nil {
		return "", fmt.Errorf("%s: invalid link %q: %w", srcPath, dest, err)
	}
	if u.Scheme != "" || u.Host != "" || u.Path == "" {
		return dest, nil
	}
	target := path.Join(path.Dir(srcPath), u.Path)
	if target == ".." || strings.HasPrefix(target, "../") {
		return "", fmt.Errorf("%s: link %q leaves the repository", srcPath, dest)
	}
	frag := ""
	if u.Fragment != "" {
		frag = "#" + u.EscapedFragment()
	}
	if p, ok := rw.pageFor(target); ok {
		return relPath(rw.outFor(srcPath), p.Out) + frag, nil
	}
	info, err := fs.Stat(rw.fsys, target)
	if err != nil {
		return "", fmt.Errorf("%s: link %q: target %q does not exist", srcPath, dest, target)
	}
	kind := "blob"
	if info.IsDir() {
		kind = "tree"
	}
	return githubURL(kind, target) + frag, nil
}

func githubURL(kind, target string) string {
	u := fmt.Sprintf("%s/%s/%s", repoURL, kind, repoBranch)
	if target == "." {
		return u
	}
	return u + "/" + target
}

func (rw *rewriter) pageFor(src string) (page, bool) {
	for _, p := range rw.pages {
		if p.Src == src {
			return p, true
		}
	}
	return page{}, false
}

func (rw *rewriter) outFor(src string) string {
	p, _ := rw.pageFor(src)
	return p.Out
}

// checkOutDir refuses output directories that could destroy source files or
// data the generator did not create.
func checkOutDir(out string, protected ...string) error {
	absOut, err := resolve(out)
	if err != nil {
		return err
	}
	if filepath.Dir(absOut) == absOut {
		return fmt.Errorf("refusing filesystem root as output directory %q", out)
	}
	for _, p := range protected {
		absP, err := resolve(p)
		if err != nil {
			return err
		}
		if absP == absOut || strings.HasPrefix(absP+string(filepath.Separator), absOut+string(filepath.Separator)) {
			return fmt.Errorf("refusing output directory %q: it is or contains %q", out, p)
		}
	}
	return checkOwned(out, absOut)
}

// checkOwned accepts a missing directory, an empty one, or one carrying the marker.
func checkOwned(out, absOut string) error {
	entries, err := os.ReadDir(absOut)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect output directory %q: %w", out, err)
	}
	if len(entries) == 0 {
		return nil
	}
	if _, err := os.Stat(filepath.Join(absOut, marker)); err != nil {
		return fmt.Errorf("refusing non-empty output directory %q: not created by this tool (no %s file)", out, marker)
	}
	return nil
}

// resolve returns an absolute path with symlinks resolved as far as the path exists.
func resolve(p string) (string, error) {
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("resolve %q: %w", p, err)
	}
	existing, rest := abs, ""
	for {
		real, err := filepath.EvalSymlinks(existing)
		if err == nil {
			return filepath.Join(real, rest), nil
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return abs, nil
		}
		rest = filepath.Join(filepath.Base(existing), rest)
		existing = parent
	}
}

func prepareOutDir(out string) error {
	if err := os.RemoveAll(out); err != nil {
		return fmt.Errorf("empty output directory %q: %w", out, err)
	}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return fmt.Errorf("create output directory %q: %w", out, err)
	}
	if err := os.WriteFile(filepath.Join(out, marker), nil, 0o644); err != nil {
		return fmt.Errorf("write marker in %q: %w", out, err)
	}
	return nil
}

var (
	idAttr   = regexp.MustCompile(`\sid="([^"]*)"`)
	linkAttr = regexp.MustCompile(`\s(?:href|src)="([^"]*)"`)
)

// checkLinks verifies that every relative href/src in the output resolves to
// an existing file and, when it has a fragment, to an existing id.
func checkLinks(out string) error {
	files, err := htmlFiles(out)
	if err != nil {
		return err
	}
	ids := map[string]map[string]bool{}
	contents := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(out, filepath.FromSlash(f)))
		if err != nil {
			return fmt.Errorf("read %s: %w", f, err)
		}
		contents[f] = string(b)
		ids[f] = collectIDs(string(b))
	}
	var problems []string
	for _, f := range files {
		problems = append(problems, fileProblems(out, f, contents[f], ids)...)
	}
	if len(problems) > 0 {
		return fmt.Errorf("%d broken link(s):\n  %s", len(problems), strings.Join(problems, "\n  "))
	}
	return nil
}

func htmlFiles(out string) ([]string, error) {
	var files []string
	err := filepath.WalkDir(out, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".html") {
			rel, err := filepath.Rel(out, p)
			if err != nil {
				return err
			}
			files = append(files, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("list html files in %q: %w", out, err)
	}
	sort.Strings(files)
	return files, nil
}

func collectIDs(content string) map[string]bool {
	ids := map[string]bool{}
	for _, m := range idAttr.FindAllStringSubmatch(content, -1) {
		ids[m[1]] = true
	}
	return ids
}

func fileProblems(out, file, content string, ids map[string]map[string]bool) []string {
	var problems []string
	for _, m := range linkAttr.FindAllStringSubmatch(content, -1) {
		if msg := linkProblem(out, file, htmlUnescape(m[1]), ids); msg != "" {
			problems = append(problems, file+": "+msg)
		}
	}
	return problems
}

// linkProblem returns a description of why href is broken, or "" if it is fine.
func linkProblem(out, file, href string, ids map[string]map[string]bool) string {
	u, err := url.Parse(href)
	if err != nil {
		return fmt.Sprintf("invalid link %q", href)
	}
	if u.Scheme != "" || u.Host != "" {
		return ""
	}
	target := file
	if u.Path != "" {
		target = path.Join(path.Dir(file), u.Path)
		if strings.HasSuffix(u.Path, "/") {
			target = path.Join(target, "index.html")
		}
	}
	info, err := os.Stat(filepath.Join(out, filepath.FromSlash(target)))
	if err != nil || info.IsDir() {
		return fmt.Sprintf("link %q: target %q not found in output", href, target)
	}
	if u.Fragment == "" || !strings.HasSuffix(target, ".html") {
		return ""
	}
	if !ids[target][u.Fragment] {
		return fmt.Sprintf("link %q: no element with id %q in %s", href, u.Fragment, target)
	}
	return ""
}

func htmlUnescape(s string) string {
	return strings.NewReplacer("&amp;", "&", "&quot;", `"`, "&#39;", "'", "&lt;", "<", "&gt;", ">").Replace(s)
}
