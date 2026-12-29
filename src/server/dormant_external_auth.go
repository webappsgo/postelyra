package server

import (
	"net/http"

	"github.com/webappsgo/postelyra/src/api"
)

func registerDormantExternalAuthRoutes(registry *api.Registry, s *Server) {
	oidcEnabled := len(s.externalOIDCLoginProviders()) > 0
	ldapEnabled := len(s.externalLDAPLoginProviders()) > 0
	samlEnabled := len(s.samlLoginProviders()) > 0
	for _, route := range []struct {
		method string
		path   string
		id     string
	}{
		{http.MethodGet, "/server/auth/oidc/{provider}", "startDormantOIDCLogin"},
		{http.MethodGet, "/server/auth/oidc/{provider}/callback", "completeDormantOIDCLogin"},
		{http.MethodGet, "/server/auth/ldap", "listDormantLDAPProviders"},
		{http.MethodGet, "/server/auth/ldap/{provider}", "startDormantLDAPLogin"},
		{http.MethodPost, "/server/auth/ldap/{provider}", "completeDormantLDAPLogin"},
		{http.MethodGet, "/server/auth/saml/{provider}", "startDormantSAMLLogin"},
		{http.MethodPost, "/server/auth/saml/{provider}/acs", "acceptDormantSAMLAssertion"},
		{http.MethodGet, "/server/auth/saml/{provider}/metadata", "getDormantSAMLMetadata"},
		{http.MethodGet, "/server/auth/saml/{provider}/slo", "startDormantSAMLSLO"},
		{http.MethodGet, "/server/auth/saml/{provider}/slo/callback", "completeDormantSAMLSLO"},
		{http.MethodPost, "/server/auth/saml/{provider}/slo/callback", "acceptDormantSAMLSLO"},
		{http.MethodGet, "/server/auth/external/username", "getDormantExternalUsername"},
		{http.MethodPost, "/server/auth/external/username", "postDormantExternalUsername"},
	} {
		handler := http.HandlerFunc(s.handleDormantExternalAuth)
		switch route.id {
		case "startDormantOIDCLogin":
			handler = s.startExternalOIDCLogin
		case "completeDormantOIDCLogin":
			handler = s.completeExternalOIDCLogin
		case "getDormantExternalUsername":
			handler = s.getExternalOIDCUsername
		case "postDormantExternalUsername":
			handler = s.postExternalOIDCUsername
		case "listDormantLDAPProviders":
			handler = s.listLDAPLoginProviders
		case "startDormantLDAPLogin", "completeDormantLDAPLogin":
			handler = s.handleLDAPLogin
		case "startDormantSAMLLogin":
			handler = s.startExternalSAMLLogin
		case "acceptDormantSAMLAssertion":
			handler = s.acceptExternalSAMLAssertion
		case "getDormantSAMLMetadata":
			handler = s.getExternalSAMLMetadata
		case "startDormantSAMLSLO":
			handler = s.startSAMLSLO
		case "completeDormantSAMLSLO":
			handler = s.completeSAMLSLO
		case "acceptDormantSAMLSLO":
			handler = s.acceptSAMLSLO
		}
		s.router.Method(route.method, route.path, handler)
	}
	for _, route := range []struct {
		method string
		path   string
		id     string
	}{
		{http.MethodGet, "/api/{api_version}/server/auth/oidc/{provider}", "startDormantOIDCAPI"},
		{http.MethodPost, "/api/{api_version}/server/auth/oidc/{provider}/callback", "completeDormantOIDCAPI"},
		{http.MethodGet, "/api/{api_version}/server/auth/ldap", "listDormantLDAPProvidersAPI"},
		{http.MethodPost, "/api/{api_version}/server/auth/ldap/{provider}", "authenticateDormantLDAPAPI"},
		{http.MethodGet, "/api/{api_version}/server/auth/saml", "listDormantSAMLProvidersAPI"},
		{http.MethodGet, "/api/{api_version}/server/auth/saml/{provider}", "startDormantSAMLAPI"},
		{http.MethodGet, "/api/{api_version}/server/auth/saml/{provider}/metadata", "getDormantSAMLMetadataAPI"},
		{http.MethodPost, "/api/{api_version}/server/auth/saml/{provider}/exchange", "exchangeDormantSAMLAPI"},
		{http.MethodPost, "/api/{api_version}/server/auth/saml/{provider}/slo", "startDormantSAMLSLOAPI"},
	} {
		handler := http.Handler(http.HandlerFunc(s.handleDormantExternalAuth))
		response := any(map[string]any{"error": "NOT_FOUND"})
		var request any
		if route.id == "listDormantLDAPProvidersAPI" {
			handler = http.HandlerFunc(s.listLDAPLoginProviders)
			response = map[string]any{"providers": []externalLoginProvider{}}
		}
		if route.id == "authenticateDormantLDAPAPI" {
			handler = http.HandlerFunc(s.handleLDAPLogin)
			response = map[string]any{"token": "bearer token", "requires_2fa": "boolean", "partial_token": "one-time MFA continuation"}
		}
		if route.id == "listDormantSAMLProvidersAPI" {
			handler = http.HandlerFunc(s.listSAMLLoginProviders)
			response = map[string]any{"providers": []externalLoginProvider{}}
		}
		if route.id == "startDormantOIDCAPI" {
			handler = http.HandlerFunc(s.startExternalOIDCLogin)
			response = map[string]any{"redirect_url": "identity provider URL", "request_id": "one-time request binding"}
		}
		if route.id == "completeDormantOIDCAPI" {
			handler = http.HandlerFunc(s.exchangeExternalOIDCAPI)
			request = map[string]any{"request_id": "one-time request binding", "code": "optional one-time code"}
			response = map[string]any{"token": "bearer token", "requires_2fa": "boolean", "partial_token": "one-time MFA continuation"}
		}
		if route.id == "startDormantSAMLAPI" {
			handler = http.HandlerFunc(s.startExternalSAMLLogin)
			response = map[string]any{"redirect_url": "identity provider URL", "request_id": "one-time request binding"}
		}
		if route.id == "getDormantSAMLMetadataAPI" {
			handler = http.HandlerFunc(s.getExternalSAMLMetadata)
		}
		if route.id == "exchangeDormantSAMLAPI" {
			handler = http.HandlerFunc(s.exchangeExternalSAMLAPI)
			request = map[string]any{"request_id": "one-time request binding", "code": "optional one-time code"}
			response = map[string]any{"token": "bearer token", "requires_2fa": "boolean", "partial_token": "one-time MFA continuation"}
		}
		if route.id == "startDormantSAMLSLOAPI" {
			handler = http.HandlerFunc(s.startSAMLSLOAPI)
			response = map[string]any{"redirect_url": "identity provider logout URL"}
		}
		listed := false
		mountedWhen := ""
		switch route.id {
		case "startDormantOIDCAPI", "completeDormantOIDCAPI":
			listed = oidcEnabled
			mountedWhen = "OIDC provider {provider} enabled"
		case "listDormantLDAPProvidersAPI":
			listed = ldapEnabled
			mountedWhen = "LDAP provider list available"
		case "authenticateDormantLDAPAPI":
			listed = ldapEnabled
			mountedWhen = "LDAP provider {provider} enabled"
		case "listDormantSAMLProvidersAPI":
			listed = samlEnabled
			mountedWhen = "SAML provider list available"
		case "startDormantSAMLAPI", "getDormantSAMLMetadataAPI", "exchangeDormantSAMLAPI", "startDormantSAMLSLOAPI":
			listed = samlEnabled
			mountedWhen = "SAML provider {provider} enabled"
		}
		authMode := "none"
		if route.id == "startDormantSAMLSLOAPI" {
			authMode = "token"
		}
		addAPIRoute(registry, api.Route{Method: route.method, Path: route.path, OperationID: route.id, Summary: "External identity authentication", Auth: authMode, Listed: listed, MountedWhen: mountedWhen, Request: request, Response: response, Handler: http.HandlerFunc(handler.ServeHTTP)})
	}
}

func (s *Server) handleDormantExternalAuth(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.Path) >= 5 && r.URL.Path[:5] == "/api/" {
		writeProfileAPIError(w, http.StatusNotFound, "External identity authentication is not enabled for this application.")
		return
	}
	s.writeFailure(w, r, http.StatusNotFound, "External identity authentication is not enabled for this application.")
}
