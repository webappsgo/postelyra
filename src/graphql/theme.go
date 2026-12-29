package graphqlapi

import "strings"

// ThemeCSS maps GraphiQL surfaces to the shared page palette.
func ThemeCSS() string {
	return strings.Join([]string{
		".graphiql-container{background:var(--color-bg-card);color:var(--color-text);font-family:var(--font-family-sans)}",
		".graphiql-container .toolbar,.graphiql-container .docExplorerShow,.graphiql-container .docExplorerHide{background:var(--color-bg-secondary);border-color:var(--color-border);color:var(--color-text)}",
		".graphiql-container .CodeMirror,.graphiql-container .CodeMirror-gutters,.graphiql-container .result-window{background:var(--color-bg);border-color:var(--color-border);color:var(--color-text)}",
		".graphiql-container .CodeMirror-linenumber,.graphiql-container .title{color:var(--color-muted)}",
		".graphiql-container button,.graphiql-container select{background:var(--color-bg-secondary);border-color:var(--color-border);color:var(--color-text)}",
		".graphiql-container a,.graphiql-container .execute-button{color:var(--color-primary)}",
		".graphiql-container .execute-button{background:var(--color-primary);color:var(--color-on-primary)}",
		".graphiql-container .docExplorer{background:var(--color-bg-card);border-color:var(--color-border);color:var(--color-text)}",
	}, "\n")
}
