package scan

import (
	"context"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"strings"

	"cve-patch-viewer/internal/applicability/task"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/rta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

type reachTargetKey struct{}

func withReachTargets(ctx context.Context, symbols []string) context.Context {
	if len(symbols) == 0 {
		return ctx
	}
	return context.WithValue(ctx, reachTargetKey{}, append([]string(nil), symbols...))
}

func reachTargets(ctx context.Context) []string {
	symbols, _ := ctx.Value(reachTargetKey{}).([]string)
	return symbols
}

// analyzeProgram loads the module once, builds one SSA program, and answers
// from that program. The dead set is the same question deadcode -json asks.
// Each main is then searched on its own so a live function is tied to the
// entry that reaches it, with one shortest call chain.
func analyzeProgram(ctx context.Context, moduleDir string, env, patterns, targets []string) moduleDeadcode {
	if err := ctx.Err(); err != nil {
		return moduleDeadcode{Status: "failed", Output: err.Error()}
	}
	cfg := &packages.Config{
		Context: ctx,
		Dir:     moduleDir,
		Env:     env,
		Mode:    packages.LoadAllSyntax | packages.NeedModule,
	}
	initial, err := packages.Load(cfg, patterns...)
	if msg := packageErrors(initial); msg != "" {
		return moduleDeadcode{Status: "failed", Output: trimRunOutput(msg), BrokenFiles: filesFromCompileError(msg)}
	}
	if err != nil {
		return moduleDeadcode{Status: "failed", Output: trimRunOutput(err.Error())}
	}
	if len(initial) == 0 {
		return moduleDeadcode{Status: "no-main", Output: "deadcode: no main packages"}
	}
	prog, pkgs := ssautil.AllPackages(initial, ssa.InstantiateGenerics)
	prog.Build()
	mains := ssautil.MainPackages(pkgs)
	if len(mains) == 0 {
		return moduleDeadcode{Status: "no-main", Output: "deadcode: no main packages"}
	}

	var allRoots []*ssa.Function
	entries := make([]mainEntry, 0, len(mains))
	for _, pkg := range mains {
		if pkg == nil || pkg.Pkg == nil {
			continue
		}
		mainFn := pkg.Func("main")
		initFn := pkg.Func("init")
		var roots []*ssa.Function
		if initFn != nil {
			roots = append(roots, initFn)
		}
		if mainFn != nil {
			roots = append(roots, mainFn)
		}
		if len(roots) == 0 {
			continue
		}
		allRoots = append(allRoots, roots...)
		entries = append(entries, mainEntry{
			importPath: pkg.Pkg.Path(),
			path:       mainFileRel(moduleDir, prog, mainFn),
			roots:      roots,
			mainFn:     mainFn,
		})
	}
	if len(allRoots) == 0 {
		return moduleDeadcode{Status: "no-main", Output: "deadcode: no main packages"}
	}

	union := rta.Analyze(allRoots, false)
	dead := deadFuncs(prog, initial, union)
	out := moduleDeadcode{Status: "ok", Dead: dead, Mains: mainsFromProgram(ctx, prog, initial, entries, targets, dead)}
	return out
}

type mainEntry struct {
	importPath string
	path       string
	roots      []*ssa.Function
	mainFn     *ssa.Function
}

func mainsFromProgram(ctx context.Context, prog *ssa.Program, initial []*packages.Package, entries []mainEntry, targets []string, dead map[string]struct{}) []task.ModuleMain {
	status := task.MainShared
	var liveTargets []string
	if len(targets) > 0 {
		status = task.MainDead
		for _, symbol := range targets {
			if _, ok := dead[symbol]; !ok {
				liveTargets = append(liveTargets, symbol)
			}
		}
	}
	out := make([]task.ModuleMain, 0, len(entries))
	for _, entry := range entries {
		if ctx.Err() != nil {
			out = append(out, task.ModuleMain{Path: entry.path, ImportPath: entry.importPath, Status: task.MainShared})
			continue
		}
		item := task.ModuleMain{Path: entry.path, ImportPath: entry.importPath, Status: status}
		if len(liveTargets) > 0 {
			item.Chains = chainsFor(prog, initial, entry.roots, liveTargets)
			if len(item.Chains) > 0 {
				item.Status = task.MainLive
			}
		}
		out = append(out, item)
	}
	return out
}

func chainsFor(prog *ssa.Program, initial []*packages.Package, roots []*ssa.Function, targets []string) []task.MainChain {
	res := rta.Analyze(roots, true)
	if res == nil || res.CallGraph == nil {
		return nil
	}
	res.CallGraph.DeleteSyntheticNodes()
	byName := sourceFuncs(prog, initial)
	var chains []task.MainChain
	for _, symbol := range targets {
		steps := pathTo(res, roots, byName[symbol])
		if len(steps) == 0 {
			continue
		}
		chains = append(chains, task.MainChain{Symbol: symbol, Steps: steps})
	}
	return chains
}

func pathTo(res *rta.Result, roots []*ssa.Function, fns []*ssa.Function) []string {
	if res == nil || res.CallGraph == nil {
		return nil
	}
	want := map[*ssa.Function]bool{}
	for _, fn := range fns {
		if fn != nil {
			want[fn] = true
		}
	}
	if len(want) == 0 {
		return nil
	}
	for _, root := range roots {
		if root != nil && want[root] {
			return limitSteps([]string{qualifiedName(root)})
		}
	}
	for _, dynamic := range []bool{false, true} {
		if steps := bfsPath(res.CallGraph, roots, want, dynamic); len(steps) > 0 {
			return limitSteps(steps)
		}
	}
	for _, fn := range fns {
		if fn == nil {
			continue
		}
		if _, ok := res.Reachable[fn]; !ok {
			continue
		}
		return limitSteps([]string{qualifiedName(fn)})
	}
	return nil
}

func bfsPath(graph *callgraph.Graph, roots []*ssa.Function, want map[*ssa.Function]bool, dynamic bool) []string {
	type mark struct {
		edge *callgraph.Edge
	}
	seen := map[*callgraph.Node]*mark{}
	var queue []*callgraph.Node
	for _, root := range roots {
		if root == nil {
			continue
		}
		node := graph.Nodes[root]
		if node == nil {
			continue
		}
		if _, ok := seen[node]; ok {
			continue
		}
		seen[node] = &mark{}
		queue = append(queue, node)
	}
	var found *callgraph.Node
	for len(queue) > 0 {
		node := queue[0]
		queue = queue[1:]
		if want[node.Func] {
			found = node
			break
		}
		for _, edge := range node.Out {
			if edge == nil || edge.Callee == nil {
				continue
			}
			if !dynamic && !staticEdge(edge) {
				continue
			}
			if _, ok := seen[edge.Callee]; ok {
				continue
			}
			seen[edge.Callee] = &mark{edge: edge}
			queue = append(queue, edge.Callee)
		}
	}
	if found == nil {
		return nil
	}
	var steps []string
	for node := found; node != nil; {
		steps = append(steps, qualifiedName(node.Func))
		mark := seen[node]
		if mark == nil || mark.edge == nil {
			break
		}
		node = mark.edge.Caller
	}
	for i, j := 0, len(steps)-1; i < j; i, j = i+1, j-1 {
		steps[i], steps[j] = steps[j], steps[i]
	}
	return steps
}

func staticEdge(edge *callgraph.Edge) bool {
	return edge.Site != nil && edge.Site.Common() != nil && edge.Site.Common().StaticCallee() != nil
}

const maxChainSteps = 40

func limitSteps(steps []string) []string {
	if len(steps) <= maxChainSteps {
		return steps
	}
	out := make([]string, 0, 20)
	out = append(out, steps[:12]...)
	out = append(out, "…")
	out = append(out, steps[len(steps)-6:]...)
	return out
}

func deadFuncs(prog *ssa.Program, initial []*packages.Package, res *rta.Result) map[string]struct{} {
	reachable := map[token.Position]bool{}
	if res != nil {
		for fn := range res.Reachable {
			if fn == nil {
				continue
			}
			if fn.Pos().IsValid() || fn.Name() == "init" {
				reachable[prog.Fset.Position(fn.Pos())] = true
			}
		}
	}
	dead := map[string]struct{}{}
	seen := map[token.Position]bool{}
	packages.Visit(initial, nil, func(p *packages.Package) {
		if p == nil {
			return
		}
		for _, file := range p.Syntax {
			for _, decl := range file.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || fd.Name == nil || p.TypesInfo == nil {
					continue
				}
				obj, _ := p.TypesInfo.Defs[fd.Name].(*types.Func)
				if obj == nil {
					continue
				}
				fn := prog.FuncValue(obj)
				if fn == nil {
					continue
				}
				posn := prog.Fset.Position(fn.Pos())
				if reachable[posn] || seen[posn] {
					continue
				}
				seen[posn] = true
				if name := qualifiedName(fn); name != "" {
					dead[name] = struct{}{}
				}
			}
		}
	})
	return dead
}

func sourceFuncs(prog *ssa.Program, initial []*packages.Package) map[string][]*ssa.Function {
	out := map[string][]*ssa.Function{}
	packages.Visit(initial, nil, func(p *packages.Package) {
		if p == nil || p.TypesInfo == nil {
			return
		}
		for _, file := range p.Syntax {
			for _, decl := range file.Decls {
				fd, ok := decl.(*ast.FuncDecl)
				if !ok || fd.Name == nil {
					continue
				}
				obj, _ := p.TypesInfo.Defs[fd.Name].(*types.Func)
				if obj == nil {
					continue
				}
				fn := prog.FuncValue(obj)
				if fn == nil {
					continue
				}
				name := qualifiedName(fn)
				if name == "" {
					continue
				}
				out[name] = append(out[name], fn)
			}
		}
	})
	return out
}

func qualifiedName(fn *ssa.Function) string {
	if fn == nil || fn.Pkg == nil || fn.Pkg.Pkg == nil {
		return ""
	}
	name := fn.Name()
	if recv := fn.Signature.Recv(); recv != nil {
		typ := recv.Type()
		if ptr, ok := typ.(*types.Pointer); ok {
			typ = ptr.Elem()
		}
		if named, ok := typ.(*types.Named); ok && named.Obj() != nil {
			name = named.Obj().Name() + "." + fn.Name()
		}
	}
	return fn.Pkg.Pkg.Path() + "." + name
}

func mainFileRel(moduleDir string, prog *ssa.Program, mainFn *ssa.Function) string {
	if mainFn == nil || !mainFn.Pos().IsValid() {
		return ""
	}
	file := prog.Fset.Position(mainFn.Pos()).Filename
	rel, err := filepath.Rel(moduleDir, file)
	if err != nil {
		return filepath.ToSlash(file)
	}
	return filepath.ToSlash(rel)
}

func packageErrors(pkgs []*packages.Package) string {
	var b strings.Builder
	packages.Visit(pkgs, nil, func(p *packages.Package) {
		for _, err := range p.Errors {
			if err.Pos != "" {
				fmt.Fprintf(&b, "%s: %s\n", err.Pos, err.Msg)
				continue
			}
			fmt.Fprintf(&b, "%s\n", err.Msg)
		}
	})
	return strings.TrimSpace(b.String())
}

func sharedMains(ctx context.Context, moduleDir string, useVendor bool) []task.ModuleMain {
	if moduleDir == "" || ctx.Err() != nil {
		return nil
	}
	graph, err := loadModuleGraph(ctx, moduleDir, deadcodeEnv(ctx, useVendor))
	if err != nil {
		return nil
	}
	var out []task.ModuleMain
	for _, pkg := range mainPackages(graph) {
		file := findMainFile(pkg.Dir)
		rel := pkg.ImportPath
		if file != "" {
			if got, err := filepath.Rel(moduleDir, file); err == nil {
				rel = filepath.ToSlash(got)
			}
		}
		if rel == "" {
			continue
		}
		out = append(out, task.ModuleMain{Path: rel, ImportPath: pkg.ImportPath, Status: task.MainShared})
	}
	return out
}

func repoSharedMains(ctx context.Context, repoPath string) []task.ModuleMain {
	mods, err := findGoMods(ctx, repoPath)
	if err != nil {
		return nil
	}
	var out []task.ModuleMain
	for _, rel := range mods {
		dir := filepath.Dir(filepath.Join(repoPath, filepath.FromSlash(rel)))
		for _, main := range sharedMains(ctx, dir, hasVendorDir(dir)) {
			if rel != "go.mod" {
				main.Path = filepath.ToSlash(filepath.Join(filepath.Dir(rel), main.Path))
			}
			out = append(out, main)
		}
	}
	return out
}

func findMainFile(dir string) string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var candidate string
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		body, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || !hasFuncMain(string(body)) {
			continue
		}
		path := filepath.Join(dir, name)
		if name == "main.go" {
			return path
		}
		if candidate == "" {
			candidate = path
		}
	}
	return candidate
}

func hasFuncMain(src string) bool {
	for _, line := range strings.Split(src, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "func main(") && (len(line) == 0 || (line[0] != ' ' && line[0] != '\t')) {
			return true
		}
	}
	return false
}

func brokenMainEntries(moduleDir string, patterns []string) []task.ModuleMain {
	var out []task.ModuleMain
	for _, pattern := range patterns {
		dir := moduleDir
		if pattern != "." && pattern != "" {
			dir = filepath.Join(moduleDir, filepath.FromSlash(strings.TrimPrefix(pattern, "./")))
		}
		rel := strings.TrimPrefix(pattern, "./")
		if file := findMainFile(dir); file != "" {
			if got, err := filepath.Rel(moduleDir, file); err == nil {
				rel = filepath.ToSlash(got)
			}
		}
		if rel == "" {
			rel = pattern
		}
		out = append(out, task.ModuleMain{Path: rel, Status: task.MainBroken})
	}
	return out
}
