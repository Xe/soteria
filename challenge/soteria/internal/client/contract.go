package client

import (
	"context"
	"fmt"
	"github.com/tetratelabs/wazero"
)

// NewValidatedFactory rejects stale or incomplete artifacts before generated
// bindings can call a missing export. Keep this guard outside generated code.
func NewValidatedFactory(ctx context.Context, config wazero.RuntimeConfig) (*SoteriaClientFactory, error) {
	factory, err := NewSoteriaClientFactory(ctx, config)
	if err != nil {
		return nil, err
	}
	required := []string{"semantics-version", "fingerprint", "start-solve", "start-search", "step", "snapshot", "cabi_realloc", "cabi_post_snapshot"}
	functions := factory.module.ExportedFunctions()
	for _, name := range required {
		if _, ok := functions[name]; !ok {
			factory.Close(context.Background())
			return nil, fmt.Errorf("soteria: client module is missing export %q; rerun go generate", name)
		}
	}
	if _, ok := factory.module.ExportedMemories()["memory"]; !ok {
		factory.Close(context.Background())
		return nil, fmt.Errorf("soteria: client module is missing export memory; rerun go generate")
	}
	return factory, nil
}
