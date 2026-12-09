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
	"time"

	"cve-patch-viewer/internal/applicability/task"
	"golang.org/x/tools/go/callgraph"
	"golang.org/x/tools/go/callgraph/rta"
	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// reachChains is the switch for per-main call graphs.
// false keeps the one module reachability check and does not build a path.
// true colors each main and stores one chain again. The chain code stays either way.
var reachChains = false

type reachTargetKey struct{}

type chainParentKey struct{}

// withChainParent remembers the task context before the first pass starts its
// own timer. Chain passes read it back and each get a fresh budget.
func withChainParent(ctx context.Context) context.Context {
	return context.WithValue(ctx, chainParentKey{}, ctx)
}

func chainParent(ctx context.Context) context.Context {
	parent, _ := ctx.Value(chainParentKey{}).(context.Context)
	if parent == nil {
		return ctx
	}
	return parent
}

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
	if err := ctx.Err(); err != nil {
		return moduleDeadcode{Status: "failed", Output: err.Error()}
	}
	// The import set is already in the loaded program. A second go list -deps
	// here would build that same graph again while the SSA program is alive.
	loaded := loadedFromProgram(initial)
	if len(loaded) == 0 {
		return moduleDeadcode{Status: "failed", Output: "не удалось получить список пакетов программы"}
	}
	listed := mainsFromProgram(chainParent(ctx), prog, moduleDir, initial, entries, targets, dead)
	return moduleDeadcode{Status: "ok", Dead: dead, Output: fmt.Sprintf("program: %d пакетов", len(initial)), Loaded: loaded, Mains: listed}
}

// loadedFromProgram is the import path of every package packages.Load kept
// for these mains, including the mains themselves.
func loadedFromProgram(initial []*packages.Package) map[string]struct{} {
	loaded := make(map[string]struct{})
	packages.Visit(initial, nil, func(p *packages.Package) {
		if p == nil || p.PkgPath == "" {
			return
		}
		loaded[p.PkgPath] = struct{}{}
	})
	return loaded
}

type mainEntry struct {
	importPath string
	path       string
	roots      []*ssa.Function
	mainFn     *ssa.Function
}

func mainsFromProgram(ctx context.Context, prog *ssa.Program, moduleDir string, initial []*packages.Package, entries []mainEntry, targets []string, dead map[string]struct{}) []task.ModuleMain {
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
	var byName map[string][]*ssa.Function
	if len(liveTargets) > 0 && reachChains {
		byName = sourceFuncs(prog, initial)
	}
	out := make([]task.ModuleMain, 0, len(entries))
	for _, entry := range entries {
		if ctx.Err() != nil {
			out = append(out, task.ModuleMain{Path: entry.path, ImportPath: entry.importPath, Status: task.MainShared})
			continue
		}
		item := task.ModuleMain{Path: entry.path, ImportPath: entry.importPath, Status: status}
		if len(liveTargets) > 0 && !reachChains {
			item.Status = task.MainShared
		} else if len(liveTargets) > 0 {
			started := time.Now()
			item.Chains = chainsFor(prog, moduleDir, byName, entry.roots, liveTargets)
			item.Status, item.Chains = settleMain(started, item.Chains)
		}
		out = append(out, item)
	}
	return out
}

// settleMain keeps a chain pass that returned inside its own budget.
// A pass that ran longer has no separate answer, so the main stays shared
// and is not painted as unreachable.
func settleMain(started time.Time, chains []task.MainChain) (string, []task.MainChain) {
	if time.Since(started) > deadcodeLimit {
		return task.MainShared, nil
	}
	if len(chains) > 0 {
		return task.MainLive, chains
	}
	return task.MainDead, nil
}

func chainsFor(prog *ssa.Program, moduleDir string, byName map[string][]*ssa.Function, roots []*ssa.Function, targets []string) []task.MainChain {
	res := rta.Analyze(roots, true)
	if res == nil || res.CallGraph == nil {
		return nil
	}
	res.CallGraph.DeleteSyntheticNodes()
	var chains []task.MainChain
	for _, symbol := range targets {
		steps := pathTo(prog, moduleDir, res, roots, byName[symbol])
		if len(steps) == 0 {
			continue
		}
		chains = append(chains, task.MainChain{Symbol: symbol, Steps: steps})
	}
	return chains
}

func pathTo(prog *ssa.Program, moduleDir string, res *rta.Result, roots []*ssa.Function, fns []*ssa.Function) []string {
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
			return []string{chainLabel(moduleDir, prog, root)}
		}
	}
	for _, dynamic := range []bool{false, true} {
		if hops := bfsHops(prog, moduleDir, res.CallGraph, roots, want, dynamic); len(hops) > 0 {
			return renderHops(hops)
		}
	}
	for _, fn := range fns {
		if fn == nil {
			continue
		}
		if _, ok := res.Reachable[fn]; !ok {
			continue
		}
		return []string{chainLabel(moduleDir, prog, fn)}
	}
	return nil
}

func bfsHops(prog *ssa.Program, moduleDir string, graph *callgraph.Graph, roots []*ssa.Function, want map[*ssa.Function]bool, dynamic bool) []chainHop {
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
	type raw struct {
		fn *ssa.Function
		in int
	}
	var rev []raw
	for node := found; node != nil; {
		mark := seen[node]
		line := 0
		var caller *callgraph.Node
		if mark != nil && mark.edge != nil {
			line = callLine(prog, mark.edge)
			caller = mark.edge.Caller
		}
		rev = append(rev, raw{fn: node.Func, in: line})
		if caller == nil {
			break
		}
		node = caller
	}
	hops := make([]chainHop, len(rev))
	for i := range rev {
		src := rev[len(rev)-1-i]
		hops[i].label = chainLabel(moduleDir, prog, src.fn)
		if i+1 < len(rev) {
			hops[i].line = rev[len(rev)-2-i].in
		}
	}
	return hops
}

func staticEdge(edge *callgraph.Edge) bool {
	return edge.Site != nil && edge.Site.Common() != nil && edge.Site.Common().StaticCallee() != nil
}

type chainHop struct {
	label string
	line  int
}

const maxChainSteps = 40

func limitHops(hops []chainHop) []chainHop {
	if len(hops) <= maxChainSteps {
		return hops
	}
	out := make([]chainHop, 0, 19)
	out = append(out, hops[:12]...)
	out = append(out, chainHop{label: "…"})
	out = append(out, hops[len(hops)-6:]...)
	return out
}

func renderHops(hops []chainHop) []string {
	hops = limitHops(hops)
	var steps []string
	for i, hop := range hops {
		if hop.label == "" {
			continue
		}
		steps = append(steps, hop.label)
		if i == len(hops)-1 || hops[i+1].label == "…" || hop.line <= 0 {
			continue
		}
		steps = append(steps, fmt.Sprintf("вызывает на строке %d", hop.line))
	}
	return steps
}

func callLine(prog *ssa.Program, edge *callgraph.Edge) int {
	if prog == nil || edge == nil || !edge.Pos().IsValid() {
		return 0
	}
	return prog.Fset.Position(edge.Pos()).Line
}

func chainLabel(moduleDir string, prog *ssa.Program, fn *ssa.Function) string {
	if fn == nil {
		return ""
	}
	name := shortName(fn)
	if name == "" {
		name = fn.String()
	}
	file := fileRel(moduleDir, prog, fn)
	if file == "" {
		return name
	}
	return name + " (" + file + ")"
}

func shortName(fn *ssa.Function) string {
	if fn == nil {
		return ""
	}
	name := fn.Name()
	if fn.Signature == nil || fn.Signature.Recv() == nil {
		return name
	}
	typ := fn.Signature.Recv().Type()
	if ptr, ok := typ.(*types.Pointer); ok {
		typ = ptr.Elem()
	}
	if named, ok := typ.(*types.Named); ok && named.Obj() != nil {
		name = named.Obj().Name() + "." + name
	}
	return name
}

func fileRel(moduleDir string, prog *ssa.Program, fn *ssa.Function) string {
	if fn == nil || prog == nil || !fn.Pos().IsValid() {
		return ""
	}
	file := prog.Fset.Position(fn.Pos()).Filename
	if moduleDir == "" {
		return filepath.ToSlash(file)
	}
	rel, err := filepath.Rel(moduleDir, file)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return filepath.ToSlash(file)
	}
	return filepath.ToSlash(rel)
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
	return fileRel(moduleDir, prog, mainFn)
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

func brokenMainEntries(moduleDir string, patterns []string, note string) []task.ModuleMain {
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
		out = append(out, task.ModuleMain{Path: rel, Status: task.MainBroken, Detail: note})
	}
	return out
}
