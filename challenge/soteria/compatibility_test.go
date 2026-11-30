package soteria

import (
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

// compatibilityModule isolates the startup contract from proof execution. Its
// exports are valid WASM functions; only the version differs between fixtures.
func compatibilityModule(version byte, includeVersion bool) []byte {
	wasm := []byte{0, 97, 115, 109, 1, 0, 0, 0}
	section := func(id byte, data []byte) { wasm = append(wasm, id, byte(len(data))); wasm = append(wasm, data...) }
	section(1, []byte{2, 0x60, 0, 1, 0x7f, 0x60, 0, 1, 0x7e})
	section(3, []byte{2, 0, 1})
	names := []string{"soteria_alloc", "soteria_verify", "soteria_solve", "soteria_step", "soteria_nonces", "soteria_nonces_len", "soteria_epochs"}
	if includeVersion {
		names = append(names, "soteria_semantics_version")
	}
	exports := []byte{byte(len(names) + 1)}
	for _, name := range names {
		exports = append(exports, byte(len(name)))
		exports = append(exports, name...)
		exports = append(exports, 0, 0)
	}
	name := "soteria_fingerprint"
	exports = append(exports, byte(len(name)))
	exports = append(exports, name...)
	exports = append(exports, 0, 1)
	// Export section exceeds one-byte LEB128; encode its length explicitly.
	wasm = append(wasm, 7, byte(len(exports))|0x80, byte(len(exports)>>7))
	wasm = append(wasm, exports...)
	section(10, []byte{2, 4, 0, 0x41, version, 0x0b, 4, 0, 0x42, 7, 0x0b})
	return wasm
}

func TestModuleSemanticsCompatibility(t *testing.T) {
	oldServer, oldClient := serverWasm, clientWasm
	defer func() { serverWasm, clientWasm = oldServer, oldClient }()
	for _, tc := range []struct {
		name    string
		version byte
		present bool
	}{
		{"mismatched", 3, true}, {"missing", 1, false}, {"unversioned", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serverWasm = compatibilityModule(2, true)
			clientWasm = compatibilityModule(tc.version, tc.present)
			err := (&Impl{}).load(t.Context())
			if tc.present {
				if err == nil || !strings.Contains(err.Error(), "semantics version") {
					t.Fatalf("expected semantics mismatch, got %v", err)
				}
			} else if !errors.Is(err, ErrMissingExport) || !strings.Contains(err.Error(), "soteria_semantics_version") {
				t.Fatalf("expected missing semantics export, got %v", err)
			}
		})
	}
}

func TestModuleSemanticsExport(t *testing.T) {
	for _, wasm := range [][]byte{clientWasm, serverWasm} {
		m, err := newModule(t.Context(), wasm)
		if err != nil {
			t.Fatal(err)
		}
		version, err := m.SemanticsVersion(t.Context())
		m.Close(t.Context())
		if err != nil || version != 2 {
			t.Fatalf("version=%d, err=%v", version, err)
		}
	}
}

func TestHostRejectsUnsupportedModuleSemantics(t *testing.T) {
	oldServer, oldClient := serverWasm, clientWasm
	defer func() { serverWasm, clientWasm = oldServer, oldClient }()
	for _, version := range []byte{1, 3} {
		serverWasm = compatibilityModule(version, true)
		clientWasm = compatibilityModule(version, true)
		err := (&Impl{}).load(t.Context())
		if err == nil || !strings.Contains(err.Error(), "semantics version") {
			t.Fatalf("version=%d expected host semantics rejection, got %v", version, err)
		}
	}
}
