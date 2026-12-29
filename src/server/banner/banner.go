package banner

import (
	"net"
	"net/url"
	"strings"

	"github.com/charmbracelet/lipgloss"

	commonbanner "github.com/webappsgo/postelyra/src/common/banner"
	"github.com/webappsgo/postelyra/src/common/i18n"
)

type ServerBannerInfo struct {
	AppName         string
	Version         string
	AppMode         string
	StartupDatetime string
	URLs            []string
	OnionAddress    string
	I2PAddress      string
	SMTPAddress     string
	ListenPort      int
	AdminToken      string
	SetupURL        string
	ForceColor      *bool
	Lang            string
}

func PrintServerStartupBanner(info ServerBannerInfo) error {
	banner := serverBanner(info)
	banner.ForceColor = info.ForceColor
	return commonbanner.Print(banner)
}

func Render(info ServerBannerInfo, width int, emojis, colors bool) string {
	banner := serverBanner(info)
	banner.Color = colors
	return commonbanner.RenderAtWidth(banner, width, emojis)
}

func serverBanner(info ServerBannerInfo) commonbanner.Banner {
	name := strings.TrimSpace(info.AppName)
	if name == "" {
		name = "Postelyra"
	}
	versionLine := name + " v" + strings.TrimSpace(info.Version)
	groups := [][]commonbanner.Line{
		{{Icon: "🚀", Plain: versionLine}},
	}
	if info.AppMode != "" {
		icon := "🔒"
		switch info.AppMode {
		case "development":
			icon = "🔧"
		case "debug":
			icon = "🐛"
		}
		groups[0] = append(groups[0], commonbanner.Line{
			Icon: icon,
			Plain: label(info.Lang, "cli.running_in_mode_label", "Mode") +
				": " + info.AppMode,
		})
	}
	for _, address := range info.URLs {
		if strings.TrimSpace(address) == "" {
			continue
		}
		groups = append(groups, []commonbanner.Line{{
			Icon: "📡",
			Plain: label(info.Lang, "cli.banner_listening_label", "Listening") +
				": " + strings.TrimSpace(address),
			Fancy: "📡 " + label(info.Lang, "cli.banner_listening_on_label", "Listening on") +
				" " + strings.TrimSpace(address),
		}})
	}
	status := make([]commonbanner.Line, 0, 4)
	for _, item := range []struct {
		icon, key, fallback, value string
	}{
		{"🕐", "cli.banner_started_label", "Started", info.StartupDatetime},
		{"🧅", "cli.banner_onion_label", "Tor", overlayURL(info.OnionAddress)},
		{"🔗", "cli.banner_i2p_label", "I2P", overlayURL(info.I2PAddress)},
		{"✉️", "cli.banner_smtp_label", "SMTP", info.SMTPAddress},
	} {
		if strings.TrimSpace(item.value) == "" {
			continue
		}
		status = append(status, commonbanner.Line{
			Icon:  item.icon,
			Plain: label(info.Lang, item.key, item.fallback) + ": " + strings.TrimSpace(item.value),
		})
	}
	if len(status) > 0 {
		groups = append(groups, status)
	}
	firstURL := ""
	if len(info.URLs) > 0 {
		firstURL = extractHostPort(info.URLs[0])
		if port := startupPort(info.URLs[0]); port != "" && !strings.Contains(firstURL, ":") {
			firstURL = net.JoinHostPort(firstURL, port)
		}
	}
	micro := name
	if firstURL != "" {
		micro += " " + firstURL
	}
	if info.SetupURL != "" {
		micro += " [SETUP]"
	}
	after := make([]string, 0, 2)
	if info.AdminToken != "" {
		after = append(after, label(info.Lang, "cli.banner_admin_token_label", "Admin token (shown once)")+": "+info.AdminToken)
	}
	if info.SetupURL != "" {
		after = append(after, label(info.Lang, "cli.banner_setup_url_label", "Setup URL")+": "+strings.TrimSpace(info.SetupURL))
	}
	return commonbanner.Banner{Groups: groups, Micro: micro, After: after}
}

func label(language, key, fallback string) string {
	translated := i18n.Translate(language, key)
	if translated == key || translated == "" {
		return fallback
	}
	return translated
}

func overlayURL(address string) string {
	address = strings.TrimSpace(address)
	if address == "" || strings.Contains(address, "://") {
		return address
	}
	return "http://" + address
}

func extractHostPort(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Hostname() == "" {
		return strings.TrimSpace(raw)
	}
	host := parsed.Hostname()
	port := parsed.Port()
	if parsed.Scheme == "http" && port == "80" || parsed.Scheme == "https" && port == "443" {
		port = ""
	}
	if port != "" {
		return net.JoinHostPort(host, port)
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func startupPort(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	port := parsed.Port()
	if port == "80" && parsed.Scheme == "http" || port == "443" && parsed.Scheme == "https" {
		return ""
	}
	return port
}

func displayWidth(value string) int {
	return lipgloss.Width(value)
}
