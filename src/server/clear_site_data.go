package server

import "net/http"

func (s *Server) shouldClearSiteDataOnLogout() bool {
	return s.cfg == nil || s.cfg.Web.Headers.ShouldClearSiteDataOnLogout()
}

func (s *Server) shouldClearSiteDataOnAccountDelete() bool {
	return s.cfg == nil || s.cfg.Web.Headers.ShouldClearSiteDataOnAccountDelete()
}

func (s *Server) shouldClearSiteDataOnConsentWithdrawal() bool {
	return s.cfg == nil || s.cfg.Web.Headers.ShouldClearSiteDataOnConsentWithdrawal()
}

func setClearSiteDataHeader(w http.ResponseWriter) {
	w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
}
