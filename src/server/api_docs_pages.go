package server

import (
	"html"
	"html/template"
	"net/http"
	"sort"
	"strings"

	"github.com/webappsgo/postelyra/src/common/i18n"
	"github.com/webappsgo/postelyra/src/swagger"
)

func (s *Server) serveDocumentationTheme(w http.ResponseWriter, r *http.Request, name, css string) {
	serveStaticAsset(w, r, name, "text/css; charset=utf-8", []byte(css), assetStamp())
}

func (s *Server) handleSwaggerDocumentation(w http.ResponseWriter, r *http.Request) {
	endpoint := s.apiBasePath() + "/server/swagger"
	page := pageData{
		Title:       documentationText(r, "docs_swagger_title"),
		Description: documentationText(r, "docs_swagger_description"),
		Lead:        documentationText(r, "docs_swagger_lead"),
		SafeHTML:    s.swaggerDocumentationContent(r, endpoint),
	}
	if !isTextBrowser(r) {
		page.ExtraStyles = []string{assetURL("vendor/swagger-ui/swagger-ui.css"), assetURL("css/swagger-theme.css")}
	}
	s.renderPage(w, r, "about", page)
}
func (s *Server) swaggerDocumentationContent(r *http.Request, endpoint string) template.HTML {
	version := s.apiVersion()
	paths, _ := swagger.Document(s.activeRouteSnapshot().apiRoutes.Routes(), version, s.cfg.Server.AdminPath)["paths"].(map[string]any)
	pathNames := make([]string, 0, len(paths))
	for routePath := range paths {
		pathNames = append(pathNames, routePath)
	}
	sort.Strings(pathNames)

	var output strings.Builder
	output.WriteString(`<section class="section-card" aria-labelledby="api-explorer-heading"><h2 id="api-explorer-heading">` + html.EscapeString(documentationText(r, "docs_swagger_card")) + `</h2><noscript><p class="alert alert-info" role="status">` + html.EscapeString(documentationText(r, "docs_interactive_needs_js")) + ` ` + html.EscapeString(documentationText(r, "docs_openapi_direct")) + ` <a href="`)
	output.WriteString(html.EscapeString(endpoint))
	output.WriteString(`">` + html.EscapeString(documentationText(r, "docs_openapi_link")) + `</a></p></noscript><div id="swagger-ui" data-spec-url="` + html.EscapeString(endpoint) + `" aria-live="polite"><p>` + html.EscapeString(documentationText(r, "docs_loading_swagger")) + `</p></div><div id="swagger-fallback"><h3>` + html.EscapeString(documentationText(r, "docs_operations")) + `</h3><ul class="stack">`)
	for _, routePath := range pathNames {
		methods, _ := paths[routePath].(map[string]any)
		methodNames := make([]string, 0, len(methods))
		for method := range methods {
			methodNames = append(methodNames, method)
		}
		sort.Strings(methodNames)
		for _, method := range methodNames {
			operation, _ := methods[method].(map[string]any)
			summary, _ := operation["summary"].(string)
			output.WriteString(`<li><strong>` + html.EscapeString(strings.ToUpper(method)) + `</strong> <code class="long-string">` + html.EscapeString(routePath) + `</code> — ` + html.EscapeString(summary) + `</li>`)
		}
	}
	output.WriteString(`</ul></div></section>`)
	if !isTextBrowser(r) {
		for _, asset := range []string{"vendor/swagger-ui/swagger-ui-bundle.js", "vendor/swagger-ui/swagger-ui-standalone-preset.js", "js/docs-swagger.js"} {
			output.WriteString(`<script defer src="` + assetURL(asset) + `"></script>`)
		}
	}
	return template.HTML(output.String())
}

func (s *Server) handleGraphQLDocumentation(w http.ResponseWriter, r *http.Request) {
	endpoint := s.apiBasePath() + "/server/graphql"
	page := pageData{
		Title:       documentationText(r, "docs_graphql_title"),
		Description: documentationText(r, "docs_graphql_description"),
		Lead:        documentationText(r, "docs_graphql_lead"),
		SafeHTML:    graphQLDocumentationContent(r, endpoint),
	}
	if !isTextBrowser(r) {
		page.ExtraStyles = []string{assetURL("vendor/graphiql/graphiql.min.css"), assetURL("css/graphql-theme.css")}
	}
	s.renderPage(w, r, "about", page)
}

func graphQLDocumentationContent(r *http.Request, endpoint string) template.HTML {
	var output strings.Builder
	output.WriteString(`<section class="section-card" aria-labelledby="graphql-explorer-heading"><h2 id="graphql-explorer-heading">` + html.EscapeString(documentationText(r, "docs_graphql_card")) + `</h2><noscript><p class="alert alert-info" role="status">` + html.EscapeString(documentationText(r, "docs_interactive_needs_js")) + ` ` + html.EscapeString(documentationText(r, "docs_graphql_get_help")) + ` <a href="`)
	output.WriteString(html.EscapeString(endpoint))
	output.WriteString(`">` + html.EscapeString(documentationText(r, "docs_graphql_link")) + `</a></p></noscript><div id="graphiql-ui"><form id="graphql-query-form" method="get" action="` + html.EscapeString(endpoint) + `" class="stack"><div class="form-group"><label for="graphql-query">` + html.EscapeString(documentationText(r, "docs_graphql_query")) + `</label><textarea class="input" id="graphql-query" name="query" rows="10" spellcheck="false">{ serverAbout { name description version features } }</textarea></div><button class="btn btn-primary" type="submit">` + html.EscapeString(documentationText(r, "docs_run_query")) + `</button></form><h3>` + html.EscapeString(documentationText(r, "docs_json_response")) + `</h3><pre id="graphql-result" aria-live="polite">` + html.EscapeString(documentationText(r, "docs_submit_query")) + `</pre></div></section>`)
	if !isTextBrowser(r) {
		for _, asset := range []string{"js/docs-graphql.js", "vendor/graphiql/react.production.min.js", "vendor/graphiql/react-dom.production.min.js", "vendor/graphiql/graphiql.min.js"} {
			output.WriteString(`<script defer src="` + assetURL(asset) + `"></script>`)
		}
	}
	return template.HTML(output.String())
}

func documentationText(r *http.Request, key string) string {
	return i18n.Translate(i18n.LangFromRequest(r), "public_pages."+key)
}
