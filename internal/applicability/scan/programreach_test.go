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
	if _, dead := res.Dead["example.com/app/pkg.Vuln"]; dead {
		t.Fatal("Vuln is in the dead set")
	}
	if _, dead := res.Dead["example.com/app/pkg.Unused"]; !dead {
		t.Fatalf("Unused is not dead: %v", keysOf(res.Dead))
	}

	byPath := map[string]task.ModuleMain{}
	for _, main := range res.Mains {
		byPath[main.Path] = main
	}
	api := byPath["cmd/api/main.go"]
	if api.Status != task.MainLive || len(api.Chains) != 1 {
		t.Fatalf("api %+v", api)
	}
	joined := strings.Join(api.Chains[0].Steps, " ")
	if !strings.Contains(joined, "example.com/app/cmd/api.main") || !strings.Contains(joined, "example.com/app/pkg.Vuln") {
		t.Fatalf("chain %v", api.Chains[0].Steps)
	}
	if byPath["cmd/worker/main.go"].Status != task.MainDead {
		t.Fatalf("worker %+v", byPath["cmd/worker/main.go"])
	}
	if byPath["cmd/broken/main.go"].Status != task.MainBroken {
		t.Fatalf("broken %+v mains %v", byPath["cmd/broken/main.go"], res.Mains)
	}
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

func TestLimitStepsFoldsTheMiddle(t *testing.T) {
	steps := make([]string, 41)
	for i := range steps {
		steps[i] = "s"
	}
	got := limitSteps(steps)
	if len(got) != 19 || got[12] != "…" || got[0] != "s" || got[len(got)-1] != "s" {
		t.Fatalf("%d %v", len(got), got)
	}
	if len(limitSteps([]string{"a", "b"})) != 2 {
		t.Fatal(limitSteps([]string{"a", "b"}))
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
