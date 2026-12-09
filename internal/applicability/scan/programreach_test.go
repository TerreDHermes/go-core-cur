package scan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"cve-patch-viewer/internal/applicability/task"
)

func TestThreeMainsOneLive(t *testing.T) {
	if reachChains {
		t.Fatal("reachChains is on; the default check must not build per-main paths")
	}
	res := threeMainResult(t)
	if _, dead := res.Dead["example.com/app/pkg.Vuln"]; dead {
		t.Fatal("Vuln is in the dead set")
	}
	if _, dead := res.Dead["example.com/app/pkg.Unused"]; !dead {
		t.Fatalf("Unused is not dead: %v", keysOf(res.Dead))
	}
	for _, pkg := range []string{"example.com/app/pkg", "example.com/app/cmd/api", "example.com/app/cmd/worker"} {
		if _, ok := res.Loaded[pkg]; !ok {
			t.Fatalf("missing %s in %v", pkg, keysOf(res.Loaded))
		}
	}
	if _, ok := res.Loaded["example.com/app/cmd/broken"]; ok {
		t.Fatalf("broken main stayed in the program: %v", keysOf(res.Loaded))
	}
	byPath := mainsByPath(res.Mains)
	for _, path := range []string{"cmd/api/main.go", "cmd/worker/main.go"} {
		main := byPath[path]
		if main.Status != task.MainShared || len(main.Chains) != 0 {
			t.Fatalf("%s %+v", path, main)
		}
	}
	if byPath["cmd/broken/main.go"].Status != task.MainBroken {
		t.Fatalf("broken %+v mains %v", byPath["cmd/broken/main.go"], res.Mains)
	}
}

func TestThreeMainsChainWhenEnabled(t *testing.T) {
	prev := reachChains
	reachChains = true
	t.Cleanup(func() { reachChains = prev })

	res := threeMainResult(t)
	byPath := mainsByPath(res.Mains)
	api := byPath["cmd/api/main.go"]
	if api.Status != task.MainLive || len(api.Chains) != 1 {
		t.Fatalf("api %+v", api)
	}
	joined := strings.Join(api.Chains[0].Steps, " → ")
	if joined != "main (cmd/api/main.go) → вызывает на строке 5 → Vuln (pkg/vuln.go)" {
		t.Fatalf("chain %v", api.Chains[0].Steps)
	}
	if byPath["cmd/worker/main.go"].Status != task.MainDead {
		t.Fatalf("worker %+v", byPath["cmd/worker/main.go"])
	}
	if byPath["cmd/broken/main.go"].Status != task.MainBroken {
		t.Fatalf("broken %+v mains %v", byPath["cmd/broken/main.go"], res.Mains)
	}
}

func threeMainResult(t *testing.T) moduleDeadcode {
	t.Helper()
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/app\n\ngo 1.22\n")
	writeFile(t, filepath.Join(root, "pkg", "vuln.go"), "package pkg\n\nfunc Vuln() {}\n\nfunc Unused() {}\n")
	writeFile(t, filepath.Join(root, "cmd", "api", "main.go"), "package main\n\nimport \"example.com/app/pkg\"\n\nfunc main() { pkg.Vuln() }\n")
	writeFile(t, filepath.Join(root, "cmd", "worker", "main.go"), "package main\n\nfunc main() {}\n")
	writeFile(t, filepath.Join(root, "cmd", "broken", "main.go"), "package main\n\nfunc main() { missing() }\n")

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	res := executeModuleDeadcode(withReachTargets(ctx, []string{"example.com/app/pkg.Vuln"}), root, false)
	if res.Status != "ok" {
		t.Fatalf("status %s: %s", res.Status, res.Output)
	}
	return res
}

func mainsByPath(mains []task.ModuleMain) map[string]task.ModuleMain {
	byPath := map[string]task.ModuleMain{}
	for _, main := range mains {
		byPath[main.Path] = main
	}
	return byPath
}

func TestSharedMainsWithoutReach(t *testing.T) {
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "go.mod"), "module example.com/app\n\ngo 1.22\n")
	writeFile(t, filepath.Join(root, "cmd", "api", "main.go"), "package main\n\nfunc main() {}\n")

	got := sharedMains(context.Background(), root, false)
	if len(got) != 1 || got[0].Status != task.MainShared || got[0].Path != "cmd/api/main.go" {
		t.Fatalf("%+v", got)
	}
}

func TestRenderHopsShowsTheCallLineAndFoldsFunctions(t *testing.T) {
	got := renderHops([]chainHop{{label: "main (cmd/api/main.go)", line: 22}, {label: "Vuln (pkg/vuln.go)"}})
	if strings.Join(got, " → ") != "main (cmd/api/main.go) → вызывает на строке 22 → Vuln (pkg/vuln.go)" {
		t.Fatal(got)
	}
	hops := make([]chainHop, 41)
	for i := range hops {
		hops[i] = chainHop{label: "f (a.go)", line: i + 1}
	}
	got = renderHops(hops)
	var ellipsis int
	for i, step := range got {
		if step == "…" {
			ellipsis = i
		}
	}
	if got[0] != "f (a.go)" || got[len(got)-1] != "f (a.go)" || got[ellipsis] != "…" {
		t.Fatal(got)
	}
	if strings.Contains(strings.Join(got[ellipsis-1:ellipsis+1], " "), "вызывает") {
		t.Fatal(got)
	}
}

func TestChainWindowKeepsAFastPassAndDropsASlowOne(t *testing.T) {
	chains := []task.MainChain{{Symbol: "pkg.Vuln", Steps: []string{"main (a.go)"}}}
	status, kept := settleMain(time.Now(), chains)
	if status != task.MainLive || len(kept) != 1 {
		t.Fatalf("fast live %s %+v", status, kept)
	}
	status, kept = settleMain(time.Now(), nil)
	if status != task.MainDead || kept != nil {
		t.Fatalf("fast dead %s %+v", status, kept)
	}
	status, kept = settleMain(time.Now().Add(-deadcodeLimit-time.Second), chains)
	if status != task.MainShared || kept != nil {
		t.Fatalf("slow %s %+v", status, kept)
	}
}

func keysOf(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for key := range set {
		out = append(out, key)
	}
	return out
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}
