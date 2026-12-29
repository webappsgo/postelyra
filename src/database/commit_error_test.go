package database

import (
	"errors"
	"testing"
)

func TestIsCommitError(t *testing.T) {
	commitErr := &CommitError{Err: errors.New("driver commit failure")}
	if !IsCommitError(commitErr) {
		t.Fatal("commit error was not identified")
	}
	if IsCommitError(errors.New("statement failure")) {
		t.Fatal("statement error was identified as a commit error")
	}
}
