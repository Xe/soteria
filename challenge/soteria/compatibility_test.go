package soteria

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/TecharoHQ/anubis/lib/challenge"
)

func TestProofSemanticsVersion(t *testing.T) {
	i := setup(t)
	random := sha256.Sum256([]byte(t.Name()))
	nonces := solve(t, random[:], difficulty)
	for _, tc := range []struct {
		name, version string
		want          error
	}{
		{"current", "2", nil},
		{"missing", "", challenge.ErrMissingField},
		{"unversioned", "0", challenge.ErrFailed},
		{"old", "1", challenge.ErrFailed},
		{"future", "3", challenge.ErrFailed},
		{"malformed", "taco", challenge.ErrFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := mkRequest(t, map[string]string{"nonces": joinNonces(nonces), "epochs": joinNonces(make([]uint32, len(nonces))), "fingerprint": i.fingerprint, "semanticsVersion": tc.version, "elapsedTime": "1"})
			err := i.Validate(req, slog.New(slog.DiscardHandler), &challenge.ValidateInput{Rule: bot(difficulty), Challenge: &challenge.Challenge{RandomData: hex.EncodeToString(random[:])}})
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestModuleSemanticsCompatibility(t *testing.T) {
	for _, tc := range []struct {
		name           string
		server, client uint32
	}{
		{"mismatched", 2, 3}, {"missing", 2, 0}, {"old", 1, 1}, {"future", 3, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateSemantics(tc.server, tc.client); err == nil || !strings.Contains(err.Error(), "semantics version") {
				t.Fatalf("expected incompatible semantics: %v", err)
			}
		})
	}
	if err := validateSemantics(2, 2); err != nil {
		t.Fatal(err)
	}
}

func TestModuleSemanticsExport(t *testing.T) {
	f, err := factories()
	if err != nil {
		t.Fatal(err)
	}
	c, err := f.client.Instantiate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(t.Context())
	s, err := f.server.Instantiate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(t.Context())
	for _, module := range []interface {
		SemanticsVersion(context.Context) (uint32, error)
	}{c, s} {
		version, err := module.SemanticsVersion(t.Context())
		if err != nil || version != supportedSemanticsVersion {
			t.Fatalf("version=%d, err=%v", version, err)
		}
	}
}
