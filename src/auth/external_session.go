package auth

import (
	"context"
	"strings"
)

type ExternalSessionMetadata struct {
	SAMLNameID       string
	SAMLSessionIndex string
}

type ExternalSessionInfo struct {
	Principal        Principal
	SessionID        string
	TokenHash        string
	Source           string
	SAMLNameID       string
	SAMLSessionIndex string
}

type externalSessionMetadataContextKey struct{}

// WithExternalSessionMetadata binds validated external-session data to a login.
func WithExternalSessionMetadata(ctx context.Context, metadata ExternalSessionMetadata) context.Context {
	if len(metadata.SAMLNameID) > 1024 || len(metadata.SAMLSessionIndex) > 1024 || strings.ContainsRune(metadata.SAMLNameID, '\x00') || strings.ContainsRune(metadata.SAMLSessionIndex, '\x00') {
		return ctx
	}
	return context.WithValue(ctx, externalSessionMetadataContextKey{}, metadata)
}

// ExternalSessionMetadataFromContext reads metadata attached to an external login.
func ExternalSessionMetadataFromContext(ctx context.Context) ExternalSessionMetadata {
	metadata, _ := ctx.Value(externalSessionMetadataContextKey{}).(ExternalSessionMetadata)
	return metadata
}
