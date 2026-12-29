package database

import (
	"errors"
	"fmt"
)

// CommitError identifies a transaction whose commit outcome is uncertain.
type CommitError struct {
	Err error
}

func (e *CommitError) Error() string {
	return fmt.Sprintf("database transaction commit outcome is uncertain: %v", e.Err)
}

func (e *CommitError) Unwrap() error {
	return e.Err
}

// IsCommitError reports whether err contains an uncertain transaction commit.
func IsCommitError(err error) bool {
	var commitErr *CommitError
	return errors.As(err, &commitErr)
}
