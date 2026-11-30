package server

import (
	"bytes"
	"context"
	"github.com/tetratelabs/wazero"
	"strings"
	"testing"
)

func TestRejectMissingExports(t *testing.T) {
	original := wasmFileSoteriaServer
	defer func() { wasmFileSoteriaServer = original }()
	for _, name := range []string{"semantics-version", "fingerprint", "verify", "verify-best", "cabi_realloc", "memory"} {
		t.Run(name, func(t *testing.T) {
			renamed := name[:len(name)-1] + "X"
			if !bytes.Contains(original, []byte(name)) {
				t.Fatalf("fixture lacks %s", name)
			}
			// Equal-length renaming keeps the real module valid while removing an export.
			wasmFileSoteriaServer = bytes.ReplaceAll(original, []byte(name), []byte(renamed))
			factory, err := NewValidatedFactory(t.Context(), wazero.NewRuntimeConfig())
			if factory != nil {
				factory.Close(context.Background())
			}
			if err == nil || !strings.Contains(err.Error(), name) {
				t.Fatalf("missing %s must fail at startup: %v", name, err)
			}
		})
	}
}
