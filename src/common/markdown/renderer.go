package markdown

import (
	"bytes"
	"html/template"

	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
)

var renderer = goldmark.New()

var policy = func() *bluemonday.Policy {
	value := bluemonday.NewPolicy()
	value.AllowElements("a", "blockquote", "br", "code", "del", "em", "h1", "h2", "h3", "h4", "h5", "h6", "hr", "li", "ol", "p", "pre", "strong", "table", "tbody", "td", "th", "thead", "tr", "ul")
	value.AllowAttrs("href").OnElements("a")
	value.AllowURLSchemes("https")
	value.AllowRelativeURLs(true)
	return value
}()

// Render converts CommonMark to HTML and removes any element or link the policy does not allow.
func Render(source string) template.HTML {
	var output bytes.Buffer
	if err := renderer.Convert([]byte(source), &output); err != nil {
		return template.HTML(policy.Sanitize(source))
	}
	return template.HTML(policy.SanitizeBytes(output.Bytes()))
}
