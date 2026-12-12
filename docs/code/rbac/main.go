package main

import (
	"context"
	"fmt"
	"strings"

	gk "github.com/xmonader/gatekeeper"
	"github.com/xmonader/gatekeeper/memstore"
)

func main() {
	ctx := context.Background()
	m := gk.New(memstore.New())

	must(m.RegisterRule("is-author", func(_ context.Context, rc gk.RuleContext) (bool, error) {
		return rc.Params["author"] == rc.Actor, nil
	}))

	items := []gk.Item{
		{Name: "editor", Type: gk.RoleType},
		{Name: "author", Type: gk.RoleType},
		{Name: "posts:read", Type: gk.PermissionType},
		{Name: "posts:update", Type: gk.PermissionType},
		{Name: "posts:update-own", Type: gk.PermissionType, Rule: "is-author"},
	}
	for _, item := range items {
		_, err := m.CreateItem(ctx, item)
		must(err)
	}

	edges := [][2]string{
		{"editor", "posts:read"},
		{"editor", "posts:update"},
		{"author", "posts:read"},
		{"author", "posts:update-own"},
	}
	for _, edge := range edges {
		must(m.AddChild(ctx, edge[0], edge[1]))
	}

	assignments := []gk.Assignment{
		{Subject: "alice", Item: "editor", Domain: "acme"},
		{Subject: "bob", Item: "author", Domain: "acme"},
		{Subject: "alice", Item: "editor", Domain: "globex"},
	}
	for _, assignment := range assignments {
		_, err := m.Assign(ctx, assignment)
		must(err)
	}

	check(ctx, m, gk.Request{Subject: "alice", Item: "posts:update", Domain: "acme"})
	check(ctx, m, gk.Request{Subject: "bob", Item: "posts:update", Domain: "acme"})
	check(ctx, m, gk.Request{
		Subject: "bob", Item: "posts:update-own", Domain: "acme",
		Params: map[string]any{"author": "bob"},
	})
	check(ctx, m, gk.Request{
		Subject: "bob", Item: "posts:update-own", Domain: "acme",
		Params: map[string]any{"author": "alice"},
	})

	access, err := m.Subjects(ctx, "posts:update-own", "acme", gk.LookupOptions{
		Params:             map[string]any{"author": "alice"},
		IncludeConditional: true,
	})
	must(err)
	for _, entry := range access {
		fmt.Printf("lookup %s: %s, conditional=%t\n", entry.Subject, entry.Effect, entry.Conditional)
	}
}

func check(ctx context.Context, m *gk.Manager, req gk.Request) {
	decision, err := m.Check(ctx, req)
	must(err)
	fmt.Printf("%s %s in %s: %s", req.Subject, req.Item, req.Domain, decision.Effect)
	if decision.Grant != nil {
		fmt.Printf(" via %s", strings.Join(decision.Grant.Path, " -> "))
	}
	fmt.Println()
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}
