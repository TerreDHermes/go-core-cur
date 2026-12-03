package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"cve-patch-viewer/internal/applicability/gitrepo"
	"cve-patch-viewer/internal/applicability/scan"
	"cve-patch-viewer/internal/applicability/task"
	"cve-patch-viewer/internal/applicability/tasksvc"
)

type Service interface {
	Create(ctx context.Context, in task.CreateInput) (string, error)
	Open(ctx context.Context, in task.CreateInput) (string, error)
	Check(ctx context.Context, in task.CreateInput) (string, error)
	Find(ctx context.Context, in task.CreateInput) (task.Task, error)
	List(ctx context.Context, f tasksvc.ListFilter) ([]task.Task, int, error)
	Get(ctx context.Context, id string) (task.Task, error)
	SetReview(ctx context.Context, id string, rating *int, text string) error
	Reviews(ctx context.Context, limit, offset int) (tasksvc.ReviewList, error)
	Cancel(ctx context.Context, id string) error
	Report(ctx context.Context, id string) (cveID, markdown string, err error)
}

// Suggestions lists repositories and branches for the analysis form.
// A failure or an empty result leaves the typed value as it is.
type Suggestions interface {
	Projects(ctx context.Context, query string) ([]gitrepo.ProjectSuggestion, error)
	Branches(ctx context.Context, componentURL, query string) ([]gitrepo.BranchSuggestion, error)
}

// PatchDocuments loads a vulnerability card from CVE Patch Analyzer.
// Status and body are the analyzer's own response. Status 0 means the call
// did not produce one, and err explains why.
type PatchDocuments interface {
	FetchDocument(ctx context.Context, id string) (status int, body []byte, err error)
}

type Handler struct {
	svc          Service
	log          *slog.Logger
	defaultModel string
	listModels   func(context.Context) ([]string, error)
	suggestions  Suggestions
	patches      PatchDocuments
	webBase      string
}

// UsePatches serves the vulnerability card and the patch through this handler.
func (h *Handler) UsePatches(src PatchDocuments) {
	h.patches = src
}

// UseModels serves the env model and the upstream model list. The token stays on the server.
func (h *Handler) UseModels(defaultModel string, list func(context.Context) ([]string, error)) {
	h.defaultModel = strings.TrimSpace(defaultModel)
	h.listModels = list
}

// UseWebBase is the public origin of the analysis page, without a trailing slash.
// An empty base redirects to /analysis/{id} on the host that received the request.
// UseSuggestions fills the project and branch fields from a GitLab group.
// A nil source makes those routes answer with an empty list.
func (h *Handler) UseSuggestions(s Suggestions) {
	h.suggestions = s
}

func (h *Handler) UseWebBase(base string) {
	h.webBase = strings.TrimRight(strings.TrimSpace(base), "/")
}

func NewHandler(svc Service, log *slog.Logger) *Handler {
	if log == nil {
		log = slog.Default()
	}
	return &Handler{svc: svc, log: log}
}

func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v1/analysis", h.create)
	mux.HandleFunc("GET /api/v1/analysis", h.list)
	mux.HandleFunc("GET /api/v1/analysis/open", h.open)
	mux.HandleFunc("GET /api/v1/analysis/status", h.check)
	mux.HandleFunc("GET /api/v1/analysis/default-model", h.defaultModelHandler)
	mux.HandleFunc("GET /api/v1/analysis/go-version", h.goVersionHandler)
	mux.HandleFunc("GET /api/v1/analysis/models", h.modelsHandler)
	mux.HandleFunc("GET /api/v1/analysis/projects", h.projectSuggestions)
	mux.HandleFunc("GET /api/v1/analysis/branches", h.branchSuggestions)
	mux.HandleFunc("GET /api/v1/analysis/reviews", h.reviews)
	mux.HandleFunc("GET /api/v1/analysis/cve/{id}/patch", h.cvePatch)
	mux.HandleFunc("GET /api/v1/analysis/cve/{id}/info", h.cveCard)
	mcp := newMCP(h)
	mux.HandleFunc("POST /mcp", mcp.serve)
	mux.HandleFunc("GET /mcp", mcp.serve)
	mux.HandleFunc("POST /api/v1/analysis/mcp", mcp.serve)
	mux.HandleFunc("GET /api/v1/analysis/mcp", mcp.serve)
	mux.HandleFunc("GET /api/v1/analysis/{id}", h.get)
	mux.HandleFunc("POST /api/v1/analysis/{id}/review", h.setReview)
	mux.HandleFunc("POST /api/v1/analysis/{id}/cancel", h.cancel)
	mux.HandleFunc("GET /api/v1/analysis/{id}/report", h.report)
	mountDocs(mux)
}

// AllowBrowser lets a page on another port call this API.
// The analysis form is served from :3000 and the API listens on :8741.
func AllowBrowser(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (h *Handler) create(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ComponentURL string `json:"component_url"`
		Branch       string `json:"branch"`
		CVEID        string `json:"cve_id"`
		PackageName  string `json:"package_name"`
		Model        string `json:"model"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	id, err := h.svc.Create(r.Context(), task.CreateInput{
		ComponentURL: body.ComponentURL,
		Branch:       body.Branch,
		CVEID:        body.CVEID,
		PackageName:  body.PackageName,
		Model:        body.Model,
	})
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]string{"id": id})
}

func (h *Handler) open(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	id, err := h.svc.Open(r.Context(), task.CreateInput{
		ComponentURL: q.Get("component_url"),
		Branch:       q.Get("branch"),
		CVEID:        q.Get("cve_id"),
		PackageName:  q.Get("package_name"),
	})
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	http.Redirect(w, r, h.analysisPage(id), http.StatusFound)
}

func (h *Handler) check(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	result, err := h.svc.Check(r.Context(), task.CreateInput{
		ComponentURL: q.Get("component_url"),
		Branch:       q.Get("branch"),
		CVEID:        q.Get("cve_id"),
		PackageName:  q.Get("package_name"),
	})
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"result": result})
}

func (h *Handler) analysisPage(id string) string {
	path := "/analysis/" + url.PathEscape(id)
	if h.webBase == "" {
		return path
	}
	return h.webBase + path
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 10
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "limit must be an integer")
			return
		}
		limit = n
	}
	offset := 0
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "offset must be an integer")
			return
		}
		offset = n
	}
	items, total, err := h.svc.List(r.Context(), tasksvc.ListFilter{
		Status:        task.Status(q.Get("status")),
		ComponentURL:  q.Get("component_url"),
		Branch:        q.Get("branch"),
		CVEID:         q.Get("cve_id"),
		PackageName:   q.Get("package_name"),
		Applicability: q.Get("applicability"),
		Limit:         limit,
		Offset:        offset,
	})
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	out := make([]taskSummary, 0, len(items))
	for _, t := range items {
		out = append(out, taskSummary{
			ID:            t.ID,
			Status:        string(t.Status),
			CVEID:         t.CVEID,
			ComponentURL:  t.ComponentURL,
			Branch:        t.Branch,
			PackageName:   t.PackageName,
			Model:         t.Model,
			CreatedAt:     t.CreatedAt,
			DurationMS:    t.DurationMS(time.Now()),
			Applicability: t.PublicApplicability(),
			Rating:        t.Rating,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": out,
		"total": total,
	})
}

type taskSummary struct {
	ID            string  `json:"id"`
	Status        string  `json:"status"`
	CVEID         string  `json:"cve_id"`
	ComponentURL  string  `json:"component_url"`
	Branch        string  `json:"branch"`
	PackageName   string  `json:"package_name"`
	Model         string  `json:"model"`
	CreatedAt     string  `json:"created_at"`
	DurationMS    *int64  `json:"duration_ms"`
	Applicability *string `json:"applicability"`
	Rating        *int    `json:"rating"`
}

func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	t, err := h.svc.Get(r.Context(), r.PathValue("id"))
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	modules := make([]moduleResponse, 0, len(t.Modules))
	for _, m := range t.Modules {
		kind := m.Applicability
		if kind == "" {
			kind = m.ReportMD.Applicability
		}
		if kind == "" {
			kind = task.ClassifyVerdict(m.Verdict)
		}
		mains := m.ReportMD.Mains
		if len(mains) == 0 && m.ReportMD.Reach != nil {
			mains = m.ReportMD.Reach.Mains
		}
		response := moduleResponse{
			GoModPath:     m.GoModPath,
			Verdict:       m.Verdict,
			Applicability: kind,
			ReportMD:      m.ReportMD.PublicText(),
			Mains:         mains,
		}
		if strings.EqualFold(t.PackageName, "stdlib") {
			response.GoVersion = m.ReportMD.Version
		}
		modules = append(modules, response)
	}
	blame := task.BlameError(t.ErrorMsg)
	writeJSON(w, http.StatusOK, taskResponse{
		ID:            t.ID,
		Status:        string(t.Status),
		ComponentURL:  t.ComponentURL,
		Branch:        t.Branch,
		CVEID:         t.CVEID,
		PackageName:   t.PackageName,
		Model:         t.Model,
		Modules:       modules,
		ErrorMsg:      t.ErrorMsg,
		ErrorSource:   blame.Source,
		ErrorHint:     blame.Hint,
		CreatedAt:     t.CreatedAt,
		UpdatedAt:     t.UpdatedAt,
		DurationMS:    t.DurationMS(time.Now()),
		Applicability: t.PublicApplicability(),
		AICalls:       t.AICalls,
		AIMinMS:       t.AIMinMS,
		AIMaxMS:       t.AIMaxMS,
		CloneMS:       t.CloneMS,
		GoModCount:    t.GoModCount,
		StopStage:     t.StopStage,
		Rating:        t.Rating,
		Review:        t.Review,
		PatchFiles:    task.VisiblePatchFiles(t.Modules),
	})
}

func (h *Handler) setReview(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Rating json.RawMessage `json:"rating"`
		Review string          `json:"review"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	rating, err := parseRating(body.Rating)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	id := r.PathValue("id")
	if err := h.svc.SetReview(r.Context(), id, rating, body.Review); err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":     id,
		"rating": rating,
		"review": strings.TrimSpace(body.Review),
	})
}

func parseRating(raw json.RawMessage) (*int, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var n int
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&n); err != nil {
		return nil, fmt.Errorf("%w: rating must be from 1 to 5", task.ErrInvalidInput)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("%w: rating must be from 1 to 5", task.ErrInvalidInput)
	}
	return &n, nil
}

func (h *Handler) reviews(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit := 10
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "limit must be an integer")
			return
		}
		limit = n
	}
	offset := 0
	if v := q.Get("offset"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "offset must be an integer")
			return
		}
		offset = n
	}
	page, err := h.svc.Reviews(r.Context(), limit, offset)
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	items := make([]reviewItem, 0, len(page.Items))
	for _, t := range page.Items {
		items = append(items, reviewItem{
			ID:           t.ID,
			Rating:       t.Rating,
			Review:       t.Review,
			CVEID:        t.CVEID,
			ComponentURL: t.ComponentURL,
			Branch:       t.Branch,
			PackageName:  t.PackageName,
			CreatedAt:    t.CreatedAt,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":   items,
		"total":   page.Total,
		"rated":   page.Rated,
		"average": page.Average,
	})
}

type reviewItem struct {
	ID           string `json:"id"`
	Rating       *int   `json:"rating"`
	Review       string `json:"review"`
	CVEID        string `json:"cve_id"`
	ComponentURL string `json:"component_url"`
	Branch       string `json:"branch"`
	PackageName  string `json:"package_name"`
	CreatedAt    string `json:"created_at"`
}

func (h *Handler) cancel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := h.svc.Cancel(r.Context(), id); err != nil {
		h.writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"id":     id,
		"status": string(task.StatusFailed),
	})
}

type taskResponse struct {
	ID            string               `json:"id"`
	Status        string               `json:"status"`
	ComponentURL  string               `json:"component_url"`
	Branch        string               `json:"branch"`
	CVEID         string               `json:"cve_id"`
	PackageName   string               `json:"package_name"`
	Model         string               `json:"model"`
	Modules       []moduleResponse     `json:"modules"`
	ErrorMsg      string               `json:"error_msg"`
	ErrorSource   string               `json:"error_source,omitempty"`
	ErrorHint     string               `json:"error_hint,omitempty"`
	CreatedAt     string               `json:"created_at"`
	UpdatedAt     string               `json:"updated_at"`
	DurationMS    *int64               `json:"duration_ms"`
	Applicability *string              `json:"applicability"`
	AICalls       int                  `json:"ai_calls"`
	AIMinMS       *int64               `json:"ai_min_ms"`
	AIMaxMS       *int64               `json:"ai_max_ms"`
	CloneMS       *int64               `json:"clone_ms"`
	GoModCount    *int                 `json:"go_mod_count"`
	StopStage     string               `json:"stop_stage"`
	Rating        *int                 `json:"rating"`
	Review        string               `json:"review"`
	PatchFiles    []task.PatchFileView `json:"patch_files"`
}

type moduleResponse struct {
	GoModPath     string            `json:"go_mod_path"`
	Verdict       string            `json:"verdict"`
	Applicability string            `json:"applicability"`
	ReportMD      string            `json:"report_md"`
	Mains         []task.ModuleMain `json:"mains,omitempty"`
	// GoVersion is the toolchain this stdlib module was checked with.
	// It is the value saved with the analysis, not the server's current setting.
	GoVersion string `json:"go_version,omitempty"`
}

func (h *Handler) goVersionHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"version": scan.CurrentGoVersion()})
}

func (h *Handler) defaultModelHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"model": h.defaultModel})
}

func (h *Handler) projectSuggestions(w http.ResponseWriter, r *http.Request) {
	items := []gitrepo.ProjectSuggestion{}
	if h.suggestions != nil {
		got, err := h.suggestions.Projects(r.Context(), clipQuery(r.URL.Query().Get("q")))
		if err != nil {
			h.log.Warn("project suggestions", "err", err)
		} else if got != nil {
			items = got
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *Handler) branchSuggestions(w http.ResponseWriter, r *http.Request) {
	items := []gitrepo.BranchSuggestion{}
	if h.suggestions != nil {
		q := r.URL.Query()
		got, err := h.suggestions.Branches(r.Context(), strings.TrimSpace(q.Get("component_url")), clipQuery(q.Get("q")))
		if err != nil {
			h.log.Warn("branch suggestions", "err", err)
		} else if got != nil {
			items = got
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func clipQuery(q string) string {
	q = strings.TrimSpace(q)
	runes := []rune(q)
	if len(runes) > 300 {
		return string(runes[:300])
	}
	return q
}

func (h *Handler) modelsHandler(w http.ResponseWriter, r *http.Request) {
	if h.listModels == nil {
		writeError(w, http.StatusServiceUnavailable, "model list is not configured")
		return
	}
	names, err := h.listModels(r.Context())
	if err != nil {
		h.log.Error("list models", "err", err)
		writeError(w, http.StatusBadGateway, "failed to fetch models")
		return
	}
	if names == nil {
		names = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"models": names})
}

func (h *Handler) report(w http.ResponseWriter, r *http.Request) {
	cveID, markdown, err := h.svc.Report(r.Context(), r.PathValue("id"))
	if err != nil {
		h.writeServiceError(w, err)
		return
	}
	filename := sanitizeFilename(cveID)
	w.Header().Set("Content-Type", "text/markdown")
	w.Header().Set("Content-Disposition", `attachment; filename="report-`+filename+`.md"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(markdown))
}

func (h *Handler) writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, task.ErrInvalidInput), errors.Is(err, task.ErrInvalidStatus):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, task.ErrNotFound):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, task.ErrNotCompleted), errors.Is(err, task.ErrNotCancellable):
		writeError(w, http.StatusConflict, err.Error())
	default:
		h.log.Error("request failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func sanitizeFilename(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		default:
			return '_'
		}
	}, s)
	if s == "" {
		return "report"
	}
	return s
}
