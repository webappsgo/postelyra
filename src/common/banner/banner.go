package banner

import (
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"golang.org/x/term"

	"github.com/webappsgo/postelyra/src/common/output"
	"github.com/webappsgo/postelyra/src/logger"
)

type Line struct {
	Icon  string
	Plain string
	Fancy string
}

func (line Line) fancy() string {
	if line.Fancy != "" {
		return line.Fancy
	}
	if line.Icon != "" {
		return line.Icon + " " + line.Plain
	}
	return line.Plain
}

type Banner struct {
	Groups [][]Line
	Micro  string
	After  []string
	Color  bool
	ForceColor *bool
}

func Render(banner Banner) string {
	fd := int(os.Stdout.Fd())
	width, _, err := term.GetSize(fd)
	if err != nil || width < 1 {
		width = 80
	}
	banner.Color = output.ColorEnabled(banner.ForceColor)
	return RenderAtWidth(banner, width, term.IsTerminal(fd) && output.EmojiEnabled())
}

func RenderAtWidth(banner Banner, width int, decorated bool) string {
	if width < 1 {
		width = 80
	}
	var out strings.Builder
	plainLines := func() {
		for _, group := range banner.Groups {
			for _, line := range group {
				out.WriteString(line.Plain)
				out.WriteByte('\n')
			}
		}
	}
	fancyLines := func() {
		for _, group := range banner.Groups {
			for _, line := range group {
				out.WriteString(line.fancy())
				out.WriteByte('\n')
			}
		}
	}
	switch {
	case !decorated:
		plainLines()
	case width < 40:
		if lipgloss.Width(banner.Micro) <= width {
			out.WriteString(banner.Micro)
			out.WriteByte('\n')
		} else if index := strings.LastIndex(banner.Micro, " "); index > 0 {
			out.WriteString(banner.Micro[:index])
			out.WriteByte('\n')
			out.WriteString(banner.Micro[index+1:])
			out.WriteByte('\n')
		} else {
			out.WriteString(banner.Micro)
			out.WriteByte('\n')
		}
	case width < 60:
		plainLines()
	case width < 80:
		fancyLines()
	default:
		if box, ok := renderBox(banner.Groups, width); ok {
			out.WriteString(box)
		} else {
			fancyLines()
		}
	}
	for _, line := range banner.After {
		out.WriteString(line)
		out.WriteByte('\n')
	}
	return colorizeFirstLine(out.String(), banner.Color)
}

func Print(banner Banner) error {
	return logger.ConsoleWrite([]byte(Render(banner)))
}

func colorizeFirstLine(value string, enabled bool) string {
	if !enabled {
		return value
	}
	if index := strings.IndexByte(value, '\n'); index >= 0 {
		return "\x1b[1;36m" + value[:index] + "\x1b[0m" + value[index:]
	}
	return "\x1b[1;36m" + value + "\x1b[0m"
}

func renderBox(groups [][]Line, width int) (string, bool) {
	inner := 0
	for _, group := range groups {
		for _, line := range group {
			inner = max(inner, lipgloss.Width(line.fancy()))
		}
	}
	if inner+6 > width {
		return "", false
	}
	bar := strings.Repeat("─", inner+4)
	var out strings.Builder
	out.WriteString("╭" + bar + "╮\n")
	for index, group := range groups {
		if index > 0 {
			out.WriteString("├" + bar + "┤\n")
		}
		for _, line := range group {
			value := line.fancy()
			out.WriteString("│  " + value + strings.Repeat(" ", inner-lipgloss.Width(value)) + "  │\n")
		}
	}
	out.WriteString("╰" + bar + "╯\n")
	return out.String(), true
}
