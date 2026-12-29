package markdown

import (
	"strings"
	"testing"
)

func TestRenderSanitizesMarkdownAndLinks(t *testing.T) {
	output := string(Render("# Help\n\n<script>alert(1)</script>\n\n[unsafe](javascript:alert(1)) [safe](/server/help)"))
	if !strings.Contains(output, "<h1>Help</h1>") || strings.Contains(output, "<script") || strings.Contains(output, "javascript:") || !strings.Contains(output, `href="/server/help"`) {
		t.Fatalf("sanitized markdown = %q", output)
	}
}
