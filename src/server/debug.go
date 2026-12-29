package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"expvar"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/http/pprof"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/webappsgo/postelyra/src/common/i18n"
)

func (s *Server) registerDebugRoutes() {
	if !bool(s.cfg.Server.Debug) {
		return
	}
	s.router.Route("/debug", func(r chi.Router) {
		r.Use(s.requireOperatorToken)
		r.Get("/pprof", pprof.Index)
		r.Handle("/pprof/heap", pprof.Handler("heap"))
		r.Handle("/pprof/goroutine", pprof.Handler("goroutine"))
		r.Handle("/pprof/allocs", pprof.Handler("allocs"))
		r.Handle("/pprof/block", pprof.Handler("block"))
		r.Handle("/pprof/mutex", pprof.Handler("mutex"))
		r.Handle("/pprof/threadcreate", pprof.Handler("threadcreate"))
		r.Get("/pprof/cmdline", s.handleDebugCmdline)
		r.Handle("/pprof/profile", http.HandlerFunc(pprof.Profile))
		r.Handle("/pprof/symbol", http.HandlerFunc(pprof.Symbol))
		r.Handle("/pprof/trace", http.HandlerFunc(pprof.Trace))
		r.Get("/vars", s.handleDebugVars)
		r.Get("/config", s.handleDebugConfig)
		r.Get("/routes", s.handleDebugRoutes)
		r.Get("/cache", s.handleDebugCache)
		r.Get("/db", s.handleDebugDB)
		r.Get("/scheduler", s.handleDebugScheduler)
		r.Get("/memory", s.handleDebugMemory)
		r.Get("/goroutines", s.handleDebugGoroutines)
		r.Get("/error500", s.handleDebugError500)
		r.Get("/components", s.handleDebugComponents)
	})
}

func (s *Server) requireOperatorToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scheme, token, found := strings.Cut(r.Header.Get("Authorization"), " ")
		if !found || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t\r\n") {
			s.writeFailure(w, r, http.StatusUnauthorized, "An operator Bearer token is required.")
			return
		}
		if !s.operatorTokenMatches(token) {
			s.writeFailure(w, r, http.StatusUnauthorized, "An operator Bearer token is required.")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleDebugCmdline(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writeResponse(w, []byte(filepath.Base(os.Args[0])+"\n"))
}

func (s *Server) handleDebugVars(w http.ResponseWriter, _ *http.Request) {
	values := make(map[string]any)
	expvar.Do(func(value expvar.KeyValue) {
		if value.Key == "cmdline" {
			values[value.Key] = []string{filepath.Base(os.Args[0])}
			return
		}
		var decoded any
		if err := json.Unmarshal([]byte(value.Value.String()), &decoded); err == nil {
			values[value.Key] = decoded
		} else {
			values[value.Key] = value.Value.String()
		}
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": values})
}

func (s *Server) handleDebugConfig(w http.ResponseWriter, _ *http.Request) {
	settings := s.cfg.Server
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"app_name":        settings.AppName,
		"mode":            settings.Mode,
		"debug":           bool(settings.Debug),
		"address":         settings.Address,
		"port":            settings.Port,
		"https_port":      settings.HTTPSPort,
		"fqdn":            settings.FQDN,
		"database_driver": settings.Database.Driver,
		"cache_type":      settings.Cache.Type,
	}})
}

func (s *Server) handleDebugRoutes(w http.ResponseWriter, r *http.Request) {
	routes := make([]map[string]string, 0)
	walk := func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		routes = append(routes, map[string]string{"method": method, "route": route})
		return nil
	}
	if err := chi.Walk(s.activeRouteSnapshot().router, walk); err != nil {
		s.writeFailure(w, r, http.StatusInternalServerError, "Registered routes could not be inspected.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"count": len(routes), "routes": routes}})
}

func (s *Server) handleDebugCache(w http.ResponseWriter, r *http.Request) {
	if s.cacheClient == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"available": false}})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	err := s.cacheClient.Ping(ctx)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"available": true, "healthy": err == nil}})
}

func (s *Server) handleDebugDB(w http.ResponseWriter, _ *http.Request) {
	if s.db == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{"ready": false}})
		return
	}
	result := map[string]any{"ready": s.db.Ready(), "driver": s.db.Driver()}
	if s.db.HasServerStore() {
		result["server"] = sqlStats(s.db.ServerStats())
	}
	if s.db.HasUsersStore() {
		result["users"] = sqlStats(s.db.UsersStats())
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result})
}

func (s *Server) handleDebugScheduler(w http.ResponseWriter, _ *http.Request) {
	if s.scheduler == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": []any{}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.scheduler.TaskStatuses()})
}

func (s *Server) handleDebugMemory(w http.ResponseWriter, _ *http.Request) {
	var memory runtime.MemStats
	runtime.ReadMemStats(&memory)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"alloc_bytes": memory.Alloc, "total_alloc_bytes": memory.TotalAlloc, "sys_bytes": memory.Sys,
		"heap_objects": memory.HeapObjects, "gc_cycles": memory.NumGC, "goroutines": runtime.NumGoroutine(),
	}})
}

func (s *Server) handleDebugGoroutines(w http.ResponseWriter, _ *http.Request) {
	buffer := make([]byte, 1<<20)
	count := runtime.Stack(buffer, true)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	writeResponse(w, buffer[:count])
}

func (s *Server) handleDebugError500(w http.ResponseWriter, r *http.Request) {
	s.writeFailure(w, r, http.StatusInternalServerError, i18n.Translate(i18n.LangFromRequest(r), "errors.internal"))
}

func (s *Server) handleDebugComponents(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	title := debugGalleryText(lang, "title")
	var body strings.Builder
	for _, theme := range []string{"light", "dark"} {
		for _, dir := range []string{"ltr", "rtl"} {
			themeLabel := "theme_" + theme
			directionLabel := "direction_ltr"
			if dir == "rtl" {
				directionLabel = "direction_rtl"
			}
			fmt.Fprintf(&body, "<section class=\"section-card stack component-gallery\" data-theme=\"%s\" dir=\"%s\" aria-labelledby=\"gallery-%s-%s\"><h2 id=\"gallery-%s-%s\">%s · %s</h2>", theme, dir, theme, dir, theme, dir, html.EscapeString(debugGalleryText(lang, themeLabel)), html.EscapeString(debugGalleryText(lang, directionLabel)))
			writeComponentExamples(&body, lang)
			body.WriteString("</section>")
		}
	}
	s.renderPage(w, r, "about", pageData{
		Title: title, Lead: debugGalleryText(lang, "lead"), Robots: "noindex,nofollow", ComponentGallery: true,
		ComponentGalleryHTML: template.HTML(body.String()),
	})
}

func debugGalleryText(lang, key string) string {
	return i18n.Translate(lang, "server_admin.debug.gallery."+key)
}

func writeComponentExamples(body *strings.Builder, lang string) {
	stateText := func(state string) string {
		key := strings.ReplaceAll(state, "-", "_")
		if state == "error" || state == "success" {
			key = "status_" + state
		}
		return html.EscapeString(debugGalleryText(lang, key))
	}
	writeGallerySection(body, debugGalleryText(lang, "button"), func() {
		for _, variant := range []string{"btn-primary", "btn-secondary", "btn-danger", "btn-ghost", "btn-icon"} {
			for _, size := range []string{"btn-sm", "", "btn-lg", "btn-xl"} {
				for _, state := range []string{"default", "hover", "active", "focus", "disabled", "loading"} {
					attrs := ""
					if state == "disabled" {
						attrs = " disabled"
					}
					if state == "active" {
						attrs = " aria-pressed=\"true\""
					}
					if state == "loading" {
						attrs = " aria-busy=\"true\""
					}
					content, labelAttribute := stateText(state), ""
					if variant == "btn-icon" {
						labelAttribute = " aria-label=\"" + stateText(state) + "\""
						content = "<span aria-hidden=\"true\">⋯</span>"
					}
					fmt.Fprintf(body, "<div class=\"stack\" data-component=\"button\" data-size=\"%s\" data-state=\"%s\"><span>%s</span><button class=\"btn %s %s\"%s%s>%s</button></div>", gallerySize(size), html.EscapeString(state), stateText(state), variant, size, attrs, labelAttribute, content)
				}
			}
		}
	})
	writeGallerySection(body, debugGalleryText(lang, "link"), func() {
		for _, state := range []string{"default", "hover", "focus", "current"} {
			current := ""
			if state == "current" {
				current = " aria-current=\"page\""
			}
			fmt.Fprintf(body, "<p data-component=\"link\" data-state=\"%s\"><a href=\"#gallery\"%s>%s · %s</a></p>", state, current, html.EscapeString(debugGalleryText(lang, "link")), stateText(state))
		}
	})
	writeGallerySection(body, debugGalleryText(lang, "input"), func() {
		for _, size := range []string{"input-sm", "", "input-lg"} {
			for _, state := range []string{"default", "hover", "focus", "invalid", "disabled", "readonly"} {
				attrs := ""
				if state == "invalid" {
					attrs = " aria-invalid=\"true\""
				}
				if state == "disabled" {
					attrs = " disabled"
				}
				if state == "readonly" {
					attrs = " readonly"
				}
				fmt.Fprintf(body, "<label class=\"form-group\" data-component=\"input\" data-size=\"%s\" data-state=\"%s\"><span>%s · %s</span><input class=\"input %s\" value=\"%s\"%s>", gallerySize(size), state, html.EscapeString(debugGalleryText(lang, "field")), stateText(state), size, html.EscapeString(debugGalleryText(lang, "example_value")), attrs)
				if state == "invalid" {
					fmt.Fprintf(body, "<span class=\"form-group-error\">%s</span>", html.EscapeString(debugGalleryText(lang, "validation_message")))
				}
				body.WriteString("</label>")
			}
		}
		fmt.Fprintf(body, "<label>%s<select class=\"input\" aria-label=\"%s\"><option>%s</option></select></label><label>%s<textarea class=\"input\" aria-label=\"%s\">%s</textarea></label>", html.EscapeString(debugGalleryText(lang, "select_example")), html.EscapeString(debugGalleryText(lang, "select_example")), html.EscapeString(debugGalleryText(lang, "option_example")), html.EscapeString(debugGalleryText(lang, "textarea_example")), html.EscapeString(debugGalleryText(lang, "textarea_example")), html.EscapeString(debugGalleryText(lang, "example_message")))
	})
	writeGallerySection(body, debugGalleryText(lang, "form_group"), func() {
		for _, state := range []string{"default", "error", "success"} {
			fmt.Fprintf(body, "<label class=\"form-group form-group--%s\" data-component=\"form-group\" data-state=\"%s\"><span class=\"form-group-label\">%s · %s</span><input class=\"input\" aria-invalid=\"%t\"><span class=\"form-group-help\">%s</span>", state, state, html.EscapeString(debugGalleryText(lang, "field")), stateText(state), state == "error", html.EscapeString(debugGalleryText(lang, "help_text")))
			if state == "error" {
				fmt.Fprintf(body, "<span class=\"form-group-error\">%s</span>", html.EscapeString(debugGalleryText(lang, "validation_message")))
			}
			body.WriteString("</label>")
		}
	})
	writeGallerySection(body, debugGalleryText(lang, "toggle"), func() {
		for _, size := range []string{"toggle-sm", "", "toggle-lg"} {
			for _, state := range []string{"off", "on", "focus", "off-disabled", "on-disabled"} {
				checked, disabled := "", ""
				if strings.HasPrefix(state, "on") {
					checked = " checked"
				}
				if strings.HasSuffix(state, "disabled") {
					disabled = " disabled"
				}
				fmt.Fprintf(body, "<label class=\"toggle %s\" data-component=\"toggle\" data-size=\"%s\" data-state=\"%s\"><input type=\"checkbox\"%s%s><span class=\"toggle-track\"><span class=\"toggle-thumb\"></span></span><span class=\"toggle-label\">%s</span></label>", size, gallerySize(size), state, checked, disabled, stateText(state))
			}
		}
	})
	writeGallerySection(body, debugGalleryText(lang, "check_radio"), func() {
		for _, kind := range []string{"checkbox", "radio"} {
			states := []string{"off", "on", "focus", "off-disabled", "on-disabled"}
			if kind == "checkbox" {
				states = append(states, "indeterminate")
			}
			for _, state := range states {
				checked, disabled, indeterminate := "", "", ""
				if strings.HasPrefix(state, "on") {
					checked = " checked"
				}
				if strings.HasSuffix(state, "disabled") {
					disabled = " disabled"
				}
				if state == "indeterminate" && kind == "checkbox" {
					indeterminate = " data-gallery-indeterminate"
				}
				kindLabel := debugGalleryText(lang, "check_radio")
				fmt.Fprintf(body, "<label class=\"check\" data-component=\"%s\" data-state=\"%s\"><input class=\"check-box\" type=\"%s\"%s%s%s><span class=\"check-label\">%s · %s</span></label>", kind, state, kind, checked, disabled, indeterminate, html.EscapeString(kindLabel), stateText(state))
			}
		}
	})
	writeGallerySection(body, debugGalleryText(lang, "tile"), func() {
		for _, size := range []string{"tile-sm", "", "tile-lg", "tile-xl"} {
			for _, state := range []string{"default", "hover", "selected", "focus", "disabled"} {
				attrs := ""
				if state == "selected" {
					attrs = " aria-checked=\"true\""
				}
				if state == "disabled" {
					attrs = " disabled"
				}
				icon := "◈"
				if state == "selected" {
					icon = "✓"
				}
				fmt.Fprintf(body, "<button class=\"tile %s\" data-component=\"tile\" data-size=\"%s\" data-state=\"%s\"%s><span class=\"tile-icon\" aria-hidden=\"true\">%s</span><span class=\"tile-label\">%s</span></button>", size, gallerySize(size), state, attrs, icon, stateText(state))
			}
		}
	})
	writeGallerySection(body, debugGalleryText(lang, "badge"), func() {
		for _, status := range []string{"ok", "warning", "error", "info", "neutral", "production", "development", "debug"} {
			for _, size := range []string{"badge-sm", "", "badge-lg"} {
				fmt.Fprintf(body, "<span class=\"badge badge-%s %s\" data-component=\"badge\" data-size=\"%s\" data-state=\"%s\">%s · %s</span>", status, size, gallerySize(size), status, statusIcon(status), html.EscapeString(debugGalleryText(lang, "status_"+status)))
			}
		}
	})
	writeGallerySection(body, debugGalleryText(lang, "alert_toast"), func() {
		for _, status := range []string{"info", "success", "warning", "error"} {
			localizedStatus := html.EscapeString(debugGalleryText(lang, "status_"+status))
			fmt.Fprintf(body, "<div class=\"alert alert-%s\" role=\"%s\" data-component=\"alert\" data-state=\"%s\"><strong class=\"alert-title\">%s</strong>%s</div>", status, alertRole(status), status, localizedStatus, html.EscapeString(debugGalleryText(lang, "example_message")))
			fmt.Fprintf(body, "<div class=\"toast toast-%s\" role=\"%s\" data-component=\"toast\" data-state=\"%s\"><span class=\"toast-icon\" aria-hidden=\"true\">%s</span><span class=\"toast-message\">%s</span><button class=\"toast-close\" aria-label=\"%s\">×</button><span class=\"toast-progress\"></span></div>", status, alertRole(status), status, statusIcon(status), html.EscapeString(debugGalleryText(lang, "example_message")), html.EscapeString(debugGalleryText(lang, "dismiss")))
		}
		fmt.Fprintf(body, "<div class=\"toast toast-removing\" role=\"status\" data-component=\"toast\" data-state=\"closing\">%s</div>", stateText("closing"))
	})
	writeGallerySection(body, debugGalleryText(lang, "modal"), func() {
		closeLabel := html.EscapeString(i18n.Translate(lang, "common.close"))
		fmt.Fprintf(body, "<dialog class=\"modal\" open aria-label=\"%s\" data-component=\"modal\" data-state=\"open\" data-gallery-modal-open><h4>%s</h4><div class=\"modal-body\">%s</div><div class=\"modal-actions\"><form method=\"dialog\"><button class=\"btn btn-secondary\" type=\"submit\" data-gallery-modal-close aria-label=\"%s\">%s</button></form><button class=\"btn btn-primary\" type=\"button\">%s</button></div></dialog><dialog class=\"modal\" open aria-label=\"%s\" data-component=\"modal\" data-state=\"closing\" data-gallery-modal-closing><h4>%s</h4><form method=\"dialog\"><button class=\"btn btn-secondary\" type=\"submit\" data-gallery-modal-close aria-label=\"%s\">%s</button></form></dialog><div class=\"modal\" popover=\"manual\" open data-component=\"popover\" data-state=\"open\">%s</div><p>%s · %s</p>", stateText("open"), stateText("open"), html.EscapeString(debugGalleryText(lang, "modal_body")), closeLabel, closeLabel, html.EscapeString(debugGalleryText(lang, "continue")), stateText("closing"), stateText("closing"), closeLabel, closeLabel, stateText("open"), stateText("focus_trap"), stateText("backdrop"))
	})
	writeGallerySection(body, debugGalleryText(lang, "table"), func() {
		for _, state := range []string{"empty", "one-row", "many-rows", "sorted"} {
			stateLabel := stateText(state)
			sortAttribute := ""
			if state == "sorted" {
				sortAttribute = " aria-sort=\"ascending\""
			}
			fmt.Fprintf(body, "<div class=\"table-wrapper\" data-component=\"table\" data-size=\"sm\" data-state=\"%s\"><table class=\"data-table data-table-sm\"><thead><tr><th scope=\"col\"%s>%s</th><th scope=\"col\">%s · %s</th></tr></thead><tbody>", state, sortAttribute, html.EscapeString(debugGalleryText(lang, "table_name")), html.EscapeString(debugGalleryText(lang, "table_status")), stateLabel)
			if state == "one-row" || state == "many-rows" || state == "sorted" {
				fmt.Fprintf(body, "<tr><td>%s</td><td>%s</td></tr>", html.EscapeString(debugGalleryText(lang, "alpha")), html.EscapeString(debugGalleryText(lang, "ready")))
			}
			if state == "many-rows" {
				fmt.Fprintf(body, "<tr><td>%s</td><td>%s</td></tr><tr><td>%s</td><td>%s</td></tr>", html.EscapeString(debugGalleryText(lang, "beta")), html.EscapeString(debugGalleryText(lang, "pending")), html.EscapeString(debugGalleryText(lang, "gamma")), html.EscapeString(debugGalleryText(lang, "complete")))
			}
			body.WriteString("</tbody></table></div>")
		}
	})
	writeGallerySection(body, debugGalleryText(lang, "navigation"), func() {
		for _, state := range []string{"default", "current", "expanded", "collapsed"} {
			current, expanded := "", "false"
			if state == "current" {
				current = " aria-current=\"page\""
			}
			if state == "expanded" {
				expanded = "true"
			}
			fmt.Fprintf(body, "<nav class=\"nav-links\" aria-label=\"%s\" data-component=\"navigation\" data-state=\"%s\"><a class=\"nav-link\" href=\"#gallery\"%s>%s</a><button class=\"nav-toggle\" aria-expanded=\"%s\">%s</button></nav>", html.EscapeString(debugGalleryText(lang, "gallery")), state, current, html.EscapeString(debugGalleryText(lang, "overview")), expanded, html.EscapeString(i18n.Translate(lang, "common.menu")))
		}
	})
	writeGallerySection(body, debugGalleryText(lang, "header_footer"), func() {
		fmt.Fprintf(body, "<header class=\"site-header\" data-component=\"header\"><a class=\"site-brand\" href=\"#gallery\">%s</a><nav class=\"nav-links\"><a class=\"nav-link\" href=\"#gallery\">%s</a></nav><div class=\"site-header-actions\"><a class=\"site-header-link\" href=\"#gallery\">%s</a></div></header><footer class=\"site-footer\" data-component=\"footer\"><nav class=\"cluster\"><a href=\"#gallery\">%s</a><a href=\"#gallery\">%s</a></nav><span class=\"footer-onion\">%s</span><span class=\"footer-i2p\">%s</span></footer>", html.EscapeString(debugGalleryText(lang, "brand")), html.EscapeString(debugGalleryText(lang, "home")), html.EscapeString(debugGalleryText(lang, "action")), html.EscapeString(debugGalleryText(lang, "about")), html.EscapeString(debugGalleryText(lang, "help")), html.EscapeString(debugGalleryText(lang, "tor_address")), html.EscapeString(debugGalleryText(lang, "i2p_address")))
	})
	writeGallerySection(body, debugGalleryText(lang, "hub_info"), func() {
		body.WriteString("<ul class=\"hub-list\" data-component=\"hub-list\">")
		for _, state := range []string{"default", "hover", "focus"} {
			fmt.Fprintf(body, "<li class=\"hub-item\"><a class=\"hub-link\" data-component=\"hub-link\" data-state=\"%s\" href=\"#gallery\"><span class=\"hub-title\">%s</span><span class=\"hub-desc\">%s · %s</span></a></li>", state, html.EscapeString(debugGalleryText(lang, "overview")), html.EscapeString(debugGalleryText(lang, "help_text")), stateText(state))
		}
		fmt.Fprintf(body, "</ul><dl class=\"info-list\" data-component=\"info-list\"><div><dt>%s</dt><dd>%s</dd></div></dl>", html.EscapeString(debugGalleryText(lang, "field")), html.EscapeString(debugGalleryText(lang, "example_value")))
	})
	writeGallerySection(body, debugGalleryText(lang, "empty_state"), func() {
		for _, size := range []string{"", "empty-state-lg", "empty-state-xl"} {
			fmt.Fprintf(body, "<div class=\"empty-state %s\" data-component=\"empty-state\" data-size=\"%s\"><span class=\"empty-state-icon\" aria-hidden=\"true\">○</span><h4 class=\"empty-state-title\">%s</h4><p class=\"empty-state-message\">%s</p></div>", size, gallerySize(size), html.EscapeString(debugGalleryText(lang, "empty_title")), html.EscapeString(debugGalleryText(lang, "empty_message")))
		}
	})
	writeGallerySection(body, debugGalleryText(lang, "site_banner"), func() {
		for _, status := range []string{"info", "warning", "error", "success"} {
			fmt.Fprintf(body, "<aside class=\"site-banner site-banner-%s\" data-component=\"site-banner\" data-state=\"%s\"><span class=\"site-banner-icon\" aria-hidden=\"true\">%s</span><span class=\"site-banner-text\">%s · %s</span><button class=\"site-banner-dismiss\" aria-label=\"%s\">×</button></aside>", status, status, statusIcon(status), html.EscapeString(debugGalleryText(lang, "banner_example")), html.EscapeString(debugGalleryText(lang, "status_"+status)), html.EscapeString(debugGalleryText(lang, "dismiss")))
		}
	})
	writeGallerySection(body, debugGalleryText(lang, "icon"), func() {
		for _, size := range []string{"icon-sm", "", "icon-lg", "icon-xl", "icon-hero"} {
			fmt.Fprintf(body, "<span class=\"icon %s\" data-component=\"icon\" data-size=\"%s\" aria-label=\"%s\" role=\"img\">◆</span>", size, gallerySize(size), html.EscapeString(debugGalleryText(lang, "icon_label")))
		}
	})
}

func gallerySize(class string) string {
	switch {
	case strings.HasSuffix(class, "-sm"):
		return "sm"
	case strings.HasSuffix(class, "-lg"):
		return "lg"
	case strings.HasSuffix(class, "-xl"):
		return "xl"
	case strings.HasSuffix(class, "-hero"):
		return "hero"
	default:
		return "md"
	}
}

func writeGallerySection(body *strings.Builder, title string, render func()) {
	fmt.Fprintf(body, "<section class=\"stack component-gallery-group\" data-component-group=\"%s\"><h3>%s</h3><div class=\"component-gallery-items\">", html.EscapeString(strings.ToLower(strings.ReplaceAll(title, " ", "-"))), html.EscapeString(title))
	render()
	body.WriteString("</div></section>")
}

func statusIcon(status string) string {
	switch status {
	case "ok", "success", "production":
		return "✓"
	case "warning", "development":
		return "⚠"
	case "error":
		return "✕"
	case "info", "debug":
		return "ⓘ"
	default:
		return "•"
	}
}

func alertRole(status string) string {
	if status == "error" || status == "warning" {
		return "alert"
	}
	return "status"
}

func sqlStats(stats sql.DBStats) map[string]any {
	return map[string]any{
		"open_connections":    stats.OpenConnections,
		"in_use":              stats.InUse,
		"idle":                stats.Idle,
		"wait_count":          stats.WaitCount,
		"wait_duration_ms":    stats.WaitDuration.Milliseconds(),
		"max_idle_closed":     stats.MaxIdleClosed,
		"max_lifetime_closed": stats.MaxLifetimeClosed,
	}
}
