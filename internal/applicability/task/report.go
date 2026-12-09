package task

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Report is the per-go.mod document. Fields stay separate for later use.
// Markdown renders the same data as one string for the download endpoint.
const (
	StageNotGo          = "not_go"
	StagePackageAbsent  = "package_absent"
	StageNoVendor       = "no_vendor"
	StageNoPatch        = "no_patch"
	StagePatchFiles     = "patch_files"
	StageStdlibUnpinned = "stdlib_unpinned"
	StageStdlibNoSource = "stdlib_no_source"
)

type Report struct {
	GoModPath       string           `json:"go_mod_path"`
	Stage           string           `json:"stage"`
	FromRoot        bool             `json:"from_root,omitempty"`
	HasVendor       bool             `json:"has_vendor"`
	VendorPath      string           `json:"vendor_path,omitempty"`
	MatchingLines   []string         `json:"matching_lines"`
	Version         string           `json:"version,omitempty"`
	VersionStatus   string           `json:"version_status,omitempty"`
	FixedVersion    string           `json:"fixed_version,omitempty"`
	PreVerdict      string           `json:"pre_verdict,omitempty"`
	DevNotes        *DevNotes        `json:"dev_notes,omitempty"`
	PatchFiles      []PatchFileMatch `json:"patch_files,omitempty"`
	FoundPatchFiles []string         `json:"found_patch_files,omitempty"`
	Grep            *GrepReport      `json:"grep,omitempty"`
	Feature         *FeatureReport   `json:"feature,omitempty"`
	Reach           *ReachReport     `json:"reach,omitempty"`
	Mains           []ModuleMain     `json:"mains,omitempty"`
	PatchApplied    *PatchApplied    `json:"patch_applied,omitempty"`
	PatchCheck      *PatchCheck      `json:"patch_check,omitempty"`
	Narrative       string           `json:"narrative,omitempty"`
	ModelNote       string           `json:"model_note,omitempty"`
	ActiveModel     string           `json:"active_model,omitempty"`
	Applicability   string           `json:"applicability,omitempty"`
	Patch           CVEPatch         `json:"patch"`
}

// DevNotes is the text of dapp/README.md when that file exists in the clone.
// A nil pointer means the file was not there and the step was skipped.
type DevNotes struct {
	Path      string `json:"path"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated,omitempty"`
}

// PatchApplied is set only when every file and every hunk of the diff is already in the tree.
// A partial match leaves the field empty, and the vulnerability stays applicable.
type PatchApplied struct {
	Applied bool   `json:"applied"`
	Detail  string `json:"detail,omitempty"`
}

const (
	PatchCheckNotRun       = "not_run"
	PatchCheckFull         = "full"
	PatchCheckPartial      = "partial"
	PatchCheckInconclusive = "inconclusive"
)

// PatchCheck is the dossier of the "is the patch already applied" step.
// It is filled even when the step does not run, so the journal can say why.
type PatchCheck struct {
	Ran     bool     `json:"ran"`
	Outcome string   `json:"outcome"`
	Detail  string   `json:"detail"`
	Files   []string `json:"files,omitempty"`
	// NotApplied lists code files where the diff is not fully present.
	// It is set only when at least one other code file already matches,
	// so the verdict can name the gap. Test files are never included.
	NotApplied []string `json:"not_applied,omitempty"`
}

// Section is the journal item for this check. It states whether the step ran,
// how the diff compared, and what that did to the verdict.
func (c PatchCheck) Section() string {
	var b strings.Builder
	b.WriteString("Проверка применения патча\n\n")
	b.WriteString(c.Detail)
	if !strings.HasSuffix(c.Detail, "\n") {
		b.WriteByte('\n')
	}
	if len(c.Files) > 0 {
		b.WriteString("\nПо файлам:\n")
		for _, line := range c.Files {
			b.WriteString("- ")
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// ReachReport is the deadcode result for functions touched by a patch that is present in the tree.
// Reachable is omitted when the tool did not answer; false is never used for a failed run.
type ReachReport struct {
	Tool      string       `json:"tool"`
	Reachable *bool        `json:"reachable,omitempty"`
	Detail    string       `json:"detail,omitempty"`
	Functions []ReachFunc  `json:"functions"`
	Mains     []ModuleMain `json:"mains,omitempty"`
}

const (
	MainLive   = "live"
	MainDead   = "dead"
	MainBroken = "broken"
	MainShared = "shared"
)

// ModuleMain is one program entry under a go.mod.
// Status live means a vulnerable function is reachable from this main.
// dead means it is not. broken means this main did not compile.
// shared means reachability was not split per main, so every entry of the module wears the module verdict.
// Detail is the compiler line for a broken entry.
type ModuleMain struct {
	Path       string      `json:"path"`
	ImportPath string      `json:"import_path,omitempty"`
	Status     string      `json:"status"`
	Detail     string      `json:"detail,omitempty"`
	Chains     []MainChain `json:"chains,omitempty"`
}

// MainChain is one shortest path from this main to a vulnerable function.
// Steps start at func main and end at that function. A step is a short name
// with its file, or the line of the call between two functions.
// The path is not cut to a fixed depth; past 40 functions the middle is folded.
type MainChain struct {
	Symbol string   `json:"symbol"`
	Steps  []string `json:"steps"`
}

// ReachFunc is one function taken from the patch and checked against one deadcode run for its module.
type ReachFunc struct {
	Symbol string `json:"symbol"`
	File   string `json:"file"`
	Text   string `json:"text,omitempty"`
	Status string `json:"status"`
	Output string `json:"output,omitempty"`
}

// FeatureReport is the no-patch check for a module that already vendors the package.
// Import is the package the vulnerability needs. Call is empty when any import of
// that package is enough, and a function name when the bug sits in an optional feature.
// Used is set only when the check finished.
type FeatureReport struct {
	Import string `json:"import,omitempty"`
	Call   string `json:"call,omitempty"`
	Used   *bool  `json:"used,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// GrepReport is the no-patch search: phrases chosen from the description
// and a bounded list of matches. The bound keeps the later model call small.
type GrepReport struct {
	// Source is "patch" when the phrases come from the diff and "description" when the model took them from the CVE text.
	Source            string        `json:"source,omitempty"`
	Patterns          []string      `json:"patterns"`
	Hits              []GrepHit     `json:"hits"`
	Excerpts          []GrepExcerpt `json:"excerpts"`
	Truncated         bool          `json:"truncated"`
	ExcerptsTruncated bool          `json:"excerpts_truncated"`
}

// GrepHit is one grep -rwn style match.
type GrepHit struct {
	Pattern string `json:"pattern"`
	Path    string `json:"path"`
	Line    int    `json:"line"`
	Text    string `json:"text"`
}

// GrepExcerpt is a bounded slice of the file around a grep hit.
// For Go it prefers the enclosing function. Later hits in the same slice do not copy it again.
type GrepExcerpt struct {
	Path string `json:"path"`
	From int    `json:"from"`
	To   int    `json:"to"`
	Text string `json:"text"`
}

// PatchFileMatch is one file from the CVE patch.
// Found is true when that file exists in this module's tree, false when it does not.
// Every patch file is listed. All false means none of the patch files are in the project.
// Relocated means the patch path is absent and Path is a different file that holds the same code.
type PatchFileMatch struct {
	Filename  string `json:"filename"`
	Found     bool   `json:"found"`
	Path      string `json:"path,omitempty"`
	Relocated bool   `json:"relocated,omitempty"`
}

// CVEPatch is the body of GET /cve/patch/{cveID}.
type CVEPatch struct {
	CVE           string            `json:"cve"`
	Description   string            `json:"description"`
	DescriptionRU string            `json:"description_ru"`
	Aliases       []string          `json:"aliases"`
	References    []CVEReference    `json:"references"`
	FixURL        string            `json:"fix_url"`
	ProjectInfo   ProjectInfo       `json:"project_info"`
	Message       string            `json:"message,omitempty"`
	Files         []PatchFile       `json:"files,omitempty"`
	FixedVersions []string          `json:"fixed_versions"`
	CVSSScores    map[string]string `json:"cvss_scores"`
	NISTDates     NISTDates         `json:"nist_dates"`
}

type CVEReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type ProjectInfo struct {
	Vendor           string   `json:"vendor"`
	Product          string   `json:"product"`
	CollectionURL    string   `json:"collection_url"`
	PackageName      string   `json:"package_name"`
	Project          string   `json:"project"`
	ProjectFromPatch string   `json:"project_from_patch,omitempty"`
	FixedVersions    []string `json:"fixed_versions"`
}

type PatchFile struct {
	Filename string `json:"filename"`
	Patch    string `json:"patch"`
}

type NISTDates struct {
	PublishedDate    string `json:"published_date"`
	LastModifiedDate string `json:"last_modified_date"`
}

// ConnectionResetPhrase is the message fragment that means the patch service
// answered before it could download the diff. The caller retries while this is set.
const ConnectionResetPhrase = "read: connection reset by peer"

func (p CVEPatch) NeedsPatchRetry() bool {
	return strings.Contains(p.Message, ConnectionResetPhrase) || strings.Contains(p.Message, "403")
}

// Markdown assembles every saved field into one document.
func (r Report) Markdown() string {
	var b strings.Builder
	title := r.GoModPath
	if r.FromRoot {
		title = "root"
	}
	fmt.Fprintf(&b, "# %s\n\n", title)
	if r.Stage != "" {
		fmt.Fprintf(&b, "Stage: `%s`\n\n", r.Stage)
	}
	if r.DevNotes != nil {
		fmt.Fprintf(&b, "Developer notes (`%s`):\n\n%s\n\n", r.DevNotes.Path, r.DevNotes.Text)
		if r.DevNotes.Truncated {
			b.WriteString("Developer notes truncated: yes\n\n")
		}
	}
	if r.FromRoot {
		b.WriteString("Search: repository root\n\n")
	} else if r.HasVendor {
		fmt.Fprintf(&b, "Vendor: yes (`%s`)\n\n", r.VendorPath)
	} else {
		b.WriteString("Vendor: no\n\n")
	}
	if r.Version != "" {
		fmt.Fprintf(&b, "Version: `%s`\n\n", r.Version)
	}
	if r.VersionStatus != "" {
		fmt.Fprintf(&b, "Version check: `%s`", r.VersionStatus)
		if r.FixedVersion != "" {
			fmt.Fprintf(&b, " (`%s`)", r.FixedVersion)
		}
		b.WriteString("\n\n")
	}
	if r.PreVerdict != "" {
		fmt.Fprintf(&b, "Pre-verdict: %s\n\n", r.PreVerdict)
	}
	if r.Feature != nil {
		if r.Feature.Import != "" {
			fmt.Fprintf(&b, "Feature import: `%s`\n\n", r.Feature.Import)
		}
		if r.Feature.Call != "" {
			fmt.Fprintf(&b, "Feature call: `%s`\n\n", r.Feature.Call)
		}
		if r.Feature.Used != nil {
			fmt.Fprintf(&b, "Feature used: `%t`\n\n", *r.Feature.Used)
		}
		if r.Feature.Detail != "" {
			fmt.Fprintf(&b, "Feature: %s\n\n", r.Feature.Detail)
		}
	}
	if r.Grep != nil {
		if r.Grep.Source != "" {
			fmt.Fprintf(&b, "Grep source: `%s`\n\n", r.Grep.Source)
		}
		b.WriteString("Grep patterns:\n\n")
		if len(r.Grep.Patterns) == 0 {
			b.WriteString("(none)\n")
		}
		for _, pattern := range r.Grep.Patterns {
			fmt.Fprintf(&b, "- `%s`\n", pattern)
		}
		b.WriteString("\nGrep hits:\n\n")
		if len(r.Grep.Hits) == 0 {
			b.WriteString("(none)\n")
		}
		for _, hit := range r.Grep.Hits {
			fmt.Fprintf(&b, "- `%s` %s:%d: %s\n", hit.Pattern, hit.Path, hit.Line, hit.Text)
		}
		if r.Grep.Truncated {
			b.WriteString("\nGrep truncated: yes\n")
		}
		b.WriteString("\nGrep excerpts:\n\n")
		if len(r.Grep.Excerpts) == 0 {
			b.WriteString("(none)\n\n")
		}
		for _, excerpt := range r.Grep.Excerpts {
			fmt.Fprintf(&b, "`%s` lines %d-%d\n\n```\n%s", excerpt.Path, excerpt.From, excerpt.To, excerpt.Text)
			if !strings.HasSuffix(excerpt.Text, "\n") {
				b.WriteByte('\n')
			}
			b.WriteString("```\n\n")
		}
		if r.Grep.ExcerptsTruncated {
			b.WriteString("Grep excerpts truncated: yes\n\n")
		}
	}
	if r.PatchApplied != nil && r.PatchApplied.Applied {
		b.WriteString("Patch applied: yes\n\n")
	}
	if r.Reach != nil {
		b.WriteString("Reachability:\n\n")
		if r.Reach.Reachable == nil {
			b.WriteString("reachable: unknown\n\n")
		} else if *r.Reach.Reachable {
			b.WriteString("reachable: true\n\n")
		} else {
			b.WriteString("reachable: false\n\n")
		}
		if r.Reach.Detail != "" {
			fmt.Fprintf(&b, "%s\n\n", r.Reach.Detail)
		}
		mains := r.Mains
		if len(mains) == 0 {
			mains = r.Reach.Mains
		}
		for _, main := range mains {
			fmt.Fprintf(&b, "- `%s` (%s)", main.Path, main.Status)
			if main.Detail != "" {
				fmt.Fprintf(&b, ": %s", main.Detail)
			}
			b.WriteByte('\n')
			for _, chain := range main.Chains {
				fmt.Fprintf(&b, "  %s\n", strings.Join(chain.Steps, " → "))
			}
		}
		for _, fn := range r.Reach.Functions {
			fmt.Fprintf(&b, "- `%s` (%s) in `%s`\n", fn.Symbol, fn.Status, fn.File)
			if fn.Text != "" {
				b.WriteString("\n```\n")
				b.WriteString(fn.Text)
				if !strings.HasSuffix(fn.Text, "\n") {
					b.WriteByte('\n')
				}
				b.WriteString("```\n\n")
			}
		}
	}
	if r.Reach == nil && len(r.Mains) > 0 {
		b.WriteString("Mains:\n\n")
		for _, main := range r.Mains {
			fmt.Fprintf(&b, "- `%s` (%s)", main.Path, main.Status)
			if main.Detail != "" {
				fmt.Fprintf(&b, ": %s", main.Detail)
			}
			b.WriteByte('\n')
		}
		b.WriteByte('\n')
	}
	if len(r.PatchFiles) > 0 {
		b.WriteString("Patch files:\n\n")
		for _, file := range r.PatchFiles {
			if file.Found {
				if file.Relocated {
					fmt.Fprintf(&b, "- `%s`: true (`%s`, тот же код по другому пути)\n", file.Filename, file.Path)
					continue
				}
				fmt.Fprintf(&b, "- `%s`: true (`%s`)\n", file.Filename, file.Path)
				continue
			}
			fmt.Fprintf(&b, "- `%s`: false\n", file.Filename)
		}
		b.WriteByte('\n')
	}
	b.WriteString("Matching lines:\n\n")
	if len(r.MatchingLines) == 0 {
		b.WriteString("(none)\n")
	}
	for _, line := range r.MatchingLines {
		b.WriteString(line)
		b.WriteByte('\n')
	}
	b.WriteString("\n## CVE patch\n\n")
	raw, err := json.MarshalIndent(r.Patch, "", "  ")
	if err != nil {
		fmt.Fprintf(&b, "failed to render patch: %s\n", err)
		return b.String()
	}
	b.Write(raw)
	b.WriteByte('\n')
	return b.String()
}

// PublicText is the analysis journal the API and the download return.
// Older rows have no narrative, so the structured markdown is used instead.
func (r Report) PublicText() string {
	body := r.Markdown()
	if strings.TrimSpace(r.Narrative) != "" {
		body = strings.TrimSpace(r.Narrative) + "\n"
	}
	if note := strings.TrimSpace(r.ModelNote); note != "" {
		body = strings.TrimRight(body, "\n") + "\n\n" + note + "\n"
	}
	if r.PatchCheck == nil {
		return body
	}
	return strings.TrimRight(body, "\n") + "\n\n" + r.PatchCheck.Section()
}
