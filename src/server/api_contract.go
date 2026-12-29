package server

import (
	"encoding/json"
	"errors"

	graphqlapi "github.com/webappsgo/postelyra/src/graphql"
	"github.com/webappsgo/postelyra/src/swagger"
)

var errAPIContractUnavailable = errors.New("API route contract is unavailable")

// APISpecSnapshots returns the deterministic generated OpenAPI and GraphQL source snapshots.
func (s *Server) APISpecSnapshots() ([]byte, []byte, error) {
	if s == nil || s.cfg == nil {
		return nil, nil, errAPIContractUnavailable
	}
	routes := s.activeRouteSnapshot().apiRoutes
	if routes == nil {
		return nil, nil, errAPIContractUnavailable
	}
	version := s.cfg.Server.APIVersion
	if version == "" {
		version = "v1"
	}
	adminPath := s.cfg.Server.AdminPath
	openAPI, err := json.MarshalIndent(swagger.Document(routes.Routes(), version, adminPath), "", "  ")
	if err != nil {
		return nil, nil, err
	}
	openAPI = append(openAPI, '\n')
	graphQL := []byte(graphqlapi.SchemaSDL(routes.Routes(), version, adminPath))
	return openAPI, graphQL, nil
}
