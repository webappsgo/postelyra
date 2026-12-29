package server

import (
	"encoding/json"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"strings"

	"github.com/webappsgo/postelyra/src/config"
)

type trackingProvider struct {
	tags string
	body string
}

func trackingJSString(value string) string {
	encoded, _ := json.Marshal(value)
	return string(encoded)
}

func trackingProviderFor(cfg config.TrackingSettings) (trackingProvider, bool) {
	id := html.EscapeString(cfg.ID)
	base := strings.TrimSuffix(cfg.URL, "/")
	switch cfg.Type {
	case "google":
		if strings.HasPrefix(cfg.ID, "G-") {
			return trackingProvider{tags: `<script async src="https://www.googletagmanager.com/gtag/js?id=` + url.QueryEscape(cfg.ID) + `"></script>`, body: "window.dataLayer=window.dataLayer||[];function gtag(){dataLayer.push(arguments);}gtag('js',new Date());gtag('config'," + trackingJSString(cfg.ID) + ");"}, true
		}
		return trackingProvider{tags: `<script async src="https://www.google-analytics.com/analytics.js"></script>`, body: "window.ga=window.ga||function(){(ga.q=ga.q||[]).push(arguments)};ga.l=+new Date;ga('create'," + trackingJSString(cfg.ID) + ",'auto');ga('send','pageview');"}, true
	case "matomo", "piwik":
		return trackingProvider{body: "var _paq=window._paq=window._paq||[];_paq.push(['trackPageView']);_paq.push(['enableLinkTracking']);_paq.push(['setTrackerUrl'," + trackingJSString(base+"/matomo.php") + "]);_paq.push(['setSiteId'," + trackingJSString(cfg.ID) + "]);var g=document.createElement('script');g.async=true;g.src=" + trackingJSString(base+"/matomo.js") + ";document.head.appendChild(g);"}, true
	case "owa":
		return trackingProvider{body: "var owa_baseUrl=" + trackingJSString(base+"/") + ";var owa_cmds=window.owa_cmds=window.owa_cmds||[];owa_cmds.push(['setSiteId'," + trackingJSString(cfg.ID) + "]);owa_cmds.push(['trackPageView']);owa_cmds.push(['trackClicks']);var o=document.createElement('script');o.async=true;o.src=owa_baseUrl+'modules/base/js/owa.tracker-combined-min.js';document.head.appendChild(o);"}, true
	case "fathom":
		src := "https://cdn.usefathom.com/script.js"
		if cfg.URL != "" {
			src = base + "/tracker.js"
		}
		return trackingProvider{tags: `<script src="` + html.EscapeString(src) + `" data-site="` + id + `" defer></script>`}, true
	case "plausible":
		src := "https://plausible.io/js/script.js"
		if cfg.URL != "" {
			src = base + "/js/script.js"
		}
		return trackingProvider{tags: `<script defer data-domain="` + id + `" src="` + html.EscapeString(src) + `"></script>`}, true
	case "umami":
		return trackingProvider{tags: `<script defer src="` + html.EscapeString(base) + `/script.js" data-website-id="` + id + `"></script>`}, true
	case "simple":
		return trackingProvider{tags: `<script async defer src="https://scripts.simpleanalyticscdn.com/latest.js"></script>`}, true
	case "cloudflare":
		return trackingProvider{tags: `<script defer src="https://static.cloudflareinsights.com/beacon.min.js" data-cf-beacon='{"token": "` + id + `"}'></script>`}, true
	case "", "none":
		return trackingProvider{}, false
	default:
		return trackingProvider{}, false
	}
}

func (s *Server) trackingAllowed(r *http.Request) bool {
	if s.torRequestHost(r) != "" || s.i2pRequestHost(r) != "" || !s.cfg.Server.Privacy.Cookies.Analytics.Enabled {
		return false
	}
	state, valid := readCookieConsent(r)
	return valid && state.Analytics && s.cfg.Server.Tracking.Type != "" && s.cfg.Server.Tracking.Type != "none"
}

func (s *Server) trackingMarkup(r *http.Request) (template.HTML, template.HTML) {
	if !s.trackingAllowed(r) {
		return "", ""
	}
	provider, ok := trackingProviderFor(currentTrackingSettings(s))
	if !ok {
		return "", ""
	}
	tags := provider.tags
	if provider.body != "" {
		tags += `<script async src="/server/tracking.js"></script>`
	}
	var noscript template.HTML
	if s.cfg.Server.Tracking.Type == "simple" {
		noscript = template.HTML(`<noscript><img src="https://queue.simpleanalyticscdn.com/noscript.gif" alt="" referrerpolicy="no-referrer-when-downgrade"></noscript>`)
	}
	return template.HTML(tags), noscript
}

func (s *Server) handleTrackingJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-cache")
	if r.Method != http.MethodGet || !s.trackingAllowed(r) {
		http.NotFound(w, r)
		return
	}
	provider, ok := trackingProviderFor(currentTrackingSettings(s))
	if !ok || provider.body == "" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(provider.body))
}

func (s *Server) trackingCSPHosts(r *http.Request) (script, connect, img []string) {
	if !s.trackingAllowed(r) {
		return nil, nil, nil
	}
	script, connect = []string{}, []string{}
	add := func(scriptHost, connectHost string) {
		if scriptHost != "" {
			script = append(script, "https://"+scriptHost)
		}
		if connectHost != "" {
			connect = append(connect, "https://"+connectHost)
		}
	}
	cfg := currentTrackingSettings(s)
	host := ""
	if parsed, err := url.Parse(cfg.URL); err == nil {
		host = parsed.Host
	}
	switch cfg.Type {
	case "google":
		if strings.HasPrefix(cfg.ID, "G-") {
			add("www.googletagmanager.com", "www.google-analytics.com")
		} else {
			add("www.google-analytics.com", "www.google-analytics.com")
		}
	case "matomo", "piwik", "owa":
		add(host, host)
	case "fathom":
		if cfg.URL == "" {
			add("cdn.usefathom.com", "api.usefathom.com")
		} else {
			add(host, host)
		}
	case "plausible":
		if cfg.URL == "" {
			add("plausible.io", "plausible.io")
		} else {
			add(host, host)
		}
	case "umami":
		add(host, host)
	case "simple":
		add("scripts.simpleanalyticscdn.com", "queue.simpleanalyticscdn.com")
		img = []string{"https://queue.simpleanalyticscdn.com"}
	case "cloudflare":
		add("static.cloudflareinsights.com", "cloudflareinsights.com")
	}
	return script, connect, img
}
