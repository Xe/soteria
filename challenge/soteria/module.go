package soteria

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

var (
	ErrMissingExport = errors.New("soteria: module is missing an export")
	ErrModuleClosed  = errors.New("soteria: module is closed")
	ErrModule        = errors.New("soteria: module returned an error code")
)

// module owns a bounded set of instances. Only the stateless verifier is
// reused: its exports consume their request buffers and drop per-call state.
// Client jobs retain state, so their instances are always closed after use.
type module struct {
	code      wazero.CompiledModule
	reuse     bool
	slots     chan struct{}
	done      chan struct{}
	mu        sync.Mutex
	idle      []api.Module
	closed    bool
	active    sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

// Each instance can grow to 8 MiB. Limit verifier linear memory to 128 MiB
// per module, even on hosts with many CPUs. Allocation is lazy.
const maxModuleInstances = 16

// wasmRuntime is shared by every module. It lives for the whole process:
// wazero.NewRuntime lazily sets a package global without locking, so
// creating runtimes concurrently is a data race.
var wasmRuntime = sync.OnceValue(func() wazero.Runtime {
	// CloseOnContextDone makes a context deadline interrupt a running call.
	// The VM takes 4 MiB (1 MiB per lane) and the rest is well under 1 MiB;
	// 128 pages (8 MiB) is a cap, not a reservation.
	cfg := wazero.NewRuntimeConfig().
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(128)

	return wazero.NewRuntimeWithConfig(context.Background(), cfg)
})

func newModule(ctx context.Context, wasm []byte, exports ...string) (*module, error) {
	code, err := wasmRuntime().CompileModule(ctx, wasm)
	if err != nil {
		return nil, fmt.Errorf("soteria: can't compile module: %w", err)
	}

	defined := code.ExportedFunctions()
	for _, name := range append([]string{"soteria_alloc", "soteria_fingerprint", "soteria_semantics_version"}, exports...) {
		if _, ok := defined[name]; !ok {
			code.Close(ctx) //nolint:errcheck
			return nil, fmt.Errorf("%w: %s", ErrMissingExport, name)
		}
	}

	_, verifier := defined["soteria_verify"]
	_, client := defined["soteria_solve"]
	return &module{
		code: code, reuse: verifier && !client,
		slots: make(chan struct{}, min(runtime.GOMAXPROCS(0), maxModuleInstances)),
		done:  make(chan struct{}),
	}, nil
}

// Close stops admission, drains active calls, then releases instances and code.
// Active calls retain their own context deadline; callers must not invoke Close
// from inside with. Cleanup uses an uncancelled context so resources are freed
// even when the context supplied to Close has already expired.
func (m *module) Close(ctx context.Context) error {
	m.closeOnce.Do(func() {
		m.mu.Lock()
		m.closed = true
		close(m.done)
		idle := m.idle
		m.idle = nil
		m.mu.Unlock()
		for _, inst := range idle {
			m.closeErr = errors.Join(m.closeErr, inst.Close(context.Background()))
		}
		m.active.Wait()
		m.closeErr = errors.Join(m.closeErr, m.code.Close(context.Background()))
	})
	return m.closeErr
}

// with grants exclusive ownership of an instance for one call. Errors, traps,
// cancellation, and panics discard the instance instead of returning it to idle.
func (m *module) with(ctx context.Context, fn func(api.Module) error) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-m.done:
		return ErrModuleClosed
	case m.slots <- struct{}{}:
	}
	defer func() { <-m.slots }()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return ErrModuleClosed
	}
	m.active.Add(1)
	var inst api.Module
	if n := len(m.idle); n > 0 {
		inst = m.idle[n-1]
		m.idle[n-1] = nil
		m.idle = m.idle[:n-1]
	}
	m.mu.Unlock()
	defer m.active.Done()
	healthy := false
	defer func() {
		if inst == nil {
			return
		}
		m.mu.Lock()
		if healthy && m.reuse && !m.closed && ctx.Err() == nil && !inst.IsClosed() {
			m.idle = append(m.idle, inst)
			m.mu.Unlock()
			return
		}
		m.mu.Unlock()
		inst.Close(context.Background()) //nolint:errcheck
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	if inst == nil {
		inst, err = wasmRuntime().InstantiateModule(ctx, m.code, wazero.NewModuleConfig().WithName(""))
		if err != nil {
			return fmt.Errorf("soteria: can't instantiate module: %w", err)
		}
	}
	err = fn(inst)
	if err == nil {
		err = ctx.Err()
	}
	healthy = err == nil
	return err
}

// Fingerprint is the opcode numbering the module was built with.
func (m *module) Fingerprint(ctx context.Context) (uint64, error) {
	var fp uint64
	err := m.with(ctx, func(inst api.Module) error {
		res, err := inst.ExportedFunction("soteria_fingerprint").Call(ctx)
		if err != nil {
			return fmt.Errorf("soteria: soteria_fingerprint: %w", err)
		}
		fp = res[0]
		return nil
	})
	return fp, err
}

// SemanticsVersion identifies the challenge semantics implemented by the module.
func (m *module) SemanticsVersion(ctx context.Context) (uint32, error) {
	var version uint32
	err := m.with(ctx, func(inst api.Module) error {
		res, err := inst.ExportedFunction("soteria_semantics_version").Call(ctx)
		if err != nil {
			return fmt.Errorf("soteria: soteria_semantics_version: %w", err)
		}
		version = uint32(res[0])
		return nil
	})
	return version, err
}

// submit copies req into a buffer from soteria_alloc and returns its
// address. The export it is passed to frees it.
func submit(ctx context.Context, inst api.Module, req []byte) (uint32, error) {
	res, err := inst.ExportedFunction("soteria_alloc").Call(ctx, uint64(len(req)))
	if err != nil {
		return 0, fmt.Errorf("soteria: soteria_alloc: %w", err)
	}
	ptr := uint32(res[0])
	if !inst.Memory().Write(ptr, req) {
		return 0, fmt.Errorf("soteria: request buffer at %d is out of range", ptr)
	}
	return ptr, nil
}

// Verify runs soteria_verify on a request that carries nonces.
func (m *module) Verify(ctx context.Context, req []byte) (bool, error) {
	var ok bool
	err := m.with(ctx, func(inst api.Module) error {
		ptr, err := submit(ctx, inst, req)
		if err != nil {
			return err
		}
		res, err := inst.ExportedFunction("soteria_verify").Call(ctx, uint64(ptr), uint64(len(req)))
		if err != nil {
			return fmt.Errorf("soteria: soteria_verify: %w", err)
		}
		switch code := int32(res[0]); code {
		case 0, 1:
			ok = code == 1
			return nil
		default:
			return fmt.Errorf("%w: soteria_verify: %d", ErrModule, code)
		}
	})
	return ok, err
}

// Solve runs a threshold-mode job to completion with the client module. The
// server never calls this; it exists so tests and tools can produce proofs
// with the same code browsers run.
func (m *module) Solve(ctx context.Context, req []byte) ([]uint32, error) {
	proofs, err := m.SolveProofs(ctx, req)
	if err != nil {
		return nil, err
	}
	nonces := make([]uint32, len(proofs))
	for j, proof := range proofs {
		if proof.Epoch != 0 {
			return nil, fmt.Errorf("%w: nonzero epoch requires SolveProofs", ErrModule)
		}
		nonces[j] = proof.Nonce
	}
	return nonces, nil
}

// SolveProofs preserves each solution's epoch. The verifier never runs this search.
func (m *module) SolveProofs(ctx context.Context, req []byte) ([]Proof, error) {
	var proofs []Proof
	err := m.with(ctx, func(inst api.Module) error {
		ptr, err := submit(ctx, inst, req)
		if err != nil {
			return err
		}
		res, err := inst.ExportedFunction("soteria_solve").Call(ctx, uint64(ptr), uint64(len(req)))
		if err != nil {
			return fmt.Errorf("soteria: soteria_solve: %w", err)
		}
		if code := int32(res[0]); code != 0 {
			return fmt.Errorf("%w: soteria_solve: %d", ErrModule, code)
		}

		step := inst.ExportedFunction("soteria_step")
		for {
			res, err := step.Call(ctx, 256)
			if err != nil {
				return fmt.Errorf("soteria: soteria_step: %w", err)
			}
			code := int32(res[0])
			if code == 1 {
				break
			}
			if code != 0 {
				return fmt.Errorf("%w: soteria_step: %d", ErrModule, code)
			}
		}

		res, err = inst.ExportedFunction("soteria_nonces").Call(ctx)
		if err != nil {
			return fmt.Errorf("soteria: soteria_nonces: %w", err)
		}
		ptr = uint32(res[0])
		res, err = inst.ExportedFunction("soteria_nonces_len").Call(ctx)
		if err != nil {
			return fmt.Errorf("soteria: soteria_nonces_len: %w", err)
		}
		n := uint32(res[0])
		buf, ok := inst.Memory().Read(ptr, n*4)
		if !ok {
			return fmt.Errorf("soteria: nonce buffer at %d is out of range", ptr)
		}
		proofs = make([]Proof, n)
		for i := range n {
			proofs[i].Nonce = binary.LittleEndian.Uint32(buf[i*4:])
		}
		res, err = inst.ExportedFunction("soteria_epochs").Call(ctx)
		if err != nil {
			return fmt.Errorf("soteria: soteria_epochs: %w", err)
		}
		ptr = uint32(res[0])
		buf, ok = inst.Memory().Read(ptr, n*4)
		if !ok {
			return fmt.Errorf("soteria: epoch buffer at %d is out of range", ptr)
		}
		for i := range n {
			proofs[i].Epoch = binary.LittleEndian.Uint32(buf[i*4:])
		}
		return nil
	})
	return proofs, err
}
