package server

import (
	"errors"
	"net/textproto"
	"testing"
)

func TestNativeMailFailureOutcome(t *testing.T) {
	for _, test := range []struct {
		name string
		err  error
		want string
	}{
		{name: "temporary smtp response", err: &textproto.Error{Code: 451, Msg: "try again later"}, want: "deferred"},
		{name: "permanent smtp response", err: &textproto.Error{Code: 550, Msg: "recipient rejected"}, want: "bounced"},
		{name: "network failure", err: errors.New("connection refused"), want: "deferred"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := nativeMailFailureOutcome(test.err); got != test.want {
				t.Fatalf("nativeMailFailureOutcome(%v) = %q, want %q", test.err, got, test.want)
			}
		})
	}
}

func TestNativeMailFinalMXFailureDefersWhenAnyMXHadTemporaryFailure(t *testing.T) {
	permanentFailure := &textproto.Error{Code: 550, Msg: "recipient rejected"}
	temporaryFailure := errors.New("connection timed out")

	if got := nativeMailFinalMXFailure(permanentFailure, temporaryFailure); !errors.Is(got, temporaryFailure) {
		t.Fatalf("final MX failure = %v, want temporary failure %v", got, temporaryFailure)
	}
	if got := nativeMailFinalMXFailure(permanentFailure, nil); !errors.Is(got, permanentFailure) {
		t.Fatalf("final MX failure = %v, want permanent failure %v", got, permanentFailure)
	}
	if got := nativeMailFinalMXFailure(nil, nil); got != nil {
		t.Fatalf("final MX failure = %v, want nil when no host produced an error", got)
	}
}
