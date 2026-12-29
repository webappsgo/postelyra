package server

import (
	"net/http"
	"runtime"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

func (s *Server) handleAdminInfo(w http.ResponseWriter, r *http.Request) {
	lang := i18n.LangFromRequest(r)
	databaseDriver := "unavailable"
	if s.db != nil {
		databaseDriver = s.db.Driver()
	}
	fields := []pageField{
		{Label: i18n.Translate(lang, "server_admin.info.application"), Value: s.cfg.Server.AppName},
		{Label: i18n.Translate(lang, "server_admin.info.version"), Value: currentBuild.Version},
		{Label: i18n.Translate(lang, "server_admin.info.commit"), Value: currentBuild.Commit},
		{Label: i18n.Translate(lang, "server_admin.info.build_date"), Value: currentBuild.BuildDate},
		{Label: i18n.Translate(lang, "server_admin.info.go_runtime"), Value: runtime.Version()},
		{Label: i18n.Translate(lang, "server_admin.info.operating_system"), Value: runtime.GOOS},
		{Label: i18n.Translate(lang, "server_admin.info.architecture"), Value: runtime.GOARCH},
		{Label: i18n.Translate(lang, "server_admin.info.database_driver"), Value: databaseDriver},
		{Label: i18n.Translate(lang, "server_admin.info.configured_fqdn"), Value: s.cfg.Server.FQDN},
		{Label: i18n.Translate(lang, "server_admin.info.admin_path"), Value: "/server/" + s.cfg.Server.AdminPath},
	}
	s.renderAdminPage(w, r, adminPageData{Title: i18n.Translate(lang, "server_admin.info.title"), Lead: i18n.Translate(lang, "server_admin.info.lead"), SectionTitle: i18n.Translate(lang, "server_admin.info.section"), Fields: fields})
}
