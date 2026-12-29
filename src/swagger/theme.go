package swagger

import "strings"

// ThemeCSS maps Swagger UI surfaces to the shared page palette.
func ThemeCSS() string {
	return strings.Join([]string{
		".swagger-ui{color:var(--color-text);font-family:var(--font-family-sans)}",
		".swagger-ui .topbar{display:none}",
		".swagger-ui .info .title,.swagger-ui .opblock-tag,.swagger-ui .opblock-summary-description{color:var(--color-text)}",
		".swagger-ui .opblock,.swagger-ui .scheme-container,.swagger-ui .model-box,.swagger-ui section.models{background:var(--color-bg-card);border-color:var(--color-border)}",
		".swagger-ui .opblock .opblock-summary,.swagger-ui .opblock-body,.swagger-ui .responses-inner,.swagger-ui .model-container{border-color:var(--color-border)}",
		".swagger-ui .opblock .opblock-summary-method,.swagger-ui .btn.execute{background:var(--color-primary);color:var(--color-on-primary)}",
		".swagger-ui input,.swagger-ui select,.swagger-ui textarea{background:var(--color-bg);border-color:var(--color-border);color:var(--color-text)}",
		".swagger-ui .markdown p,.swagger-ui .renderedMarkdown p,.swagger-ui .parameter__name,.swagger-ui .response-col_status{color:var(--color-text)}",
		".swagger-ui .parameter__type,.swagger-ui .prop-type,.swagger-ui .prop-format{color:var(--color-muted)}",
		".swagger-ui a,.swagger-ui .info a{color:var(--color-primary)}",
		".swagger-ui pre,.swagger-ui .microlight{background:var(--color-bg-secondary);color:var(--color-text)}",
	}, "\n")
}
