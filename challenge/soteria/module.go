package soteria

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"

	"github.com/Xe/soteria/challenge/soteria/internal/client"
	"github.com/Xe/soteria/challenge/soteria/internal/server"
	"github.com/tetratelabs/wazero"
)

// Factories compile once and live for the process lifetime. Initialize runtimes
// serially: concurrent wazero runtime initialization can race internally.
type bindings struct {
	client *client.SoteriaClientFactory
	server *server.SoteriaServerFactory
}

var factories = sync.OnceValues(func() (*bindings, error) {
	ctx := context.Background()
	cfg := wazero.NewRuntimeConfig().WithCloseOnContextDone(true).WithMemoryLimitPages(128)
	c, err := client.NewValidatedFactory(ctx, cfg)
	if err != nil {
		return nil, err
	}
	s, err := server.NewValidatedFactory(ctx, cfg)
	if err != nil {
		c.Close(ctx)
		return nil, err
	}
	return &bindings{client: c, server: s}, nil
})

// verifier owns a bounded set of instances. Only the stateless verifier is
// reused: its exports consume their request buffers and drop per-call state.
// Client jobs retain state, so their instances are always closed after use.
type verifier struct {
	factory   *server.SoteriaServerFactory
	slots     chan struct{}
	done      chan struct{}
	mu        sync.Mutex
	idle      []*verifierInstance
	closed    bool
	active    sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

// Each instance can grow to 8 MiB. Limit verifier linear memory to 128 MiB
// per module, even on hosts with many CPUs. Allocation is lazy.
const maxModuleInstances = 16

var ErrModuleClosed = errors.New("soteria: verifier is closed")

type verifierInstance struct {
	*server.SoteriaServerInstance
	closed bool
}

func (i *verifierInstance) Close(ctx context.Context) error {
	i.closed = true
	return i.SoteriaServerInstance.Close(ctx)
}
func (i *verifierInstance) IsClosed() bool { return i.closed }

func newVerifier(factory *server.SoteriaServerFactory) *verifier {
	return &verifier{factory: factory, slots: make(chan struct{}, min(runtime.GOMAXPROCS(0), maxModuleInstances)), done: make(chan struct{})}
}

// Close stops admission, drains active calls, then releases pooled instances.
// Compiled code belongs to the process-lifetime factory.
// Active calls retain their own context deadline; callers must not invoke Close
// from inside with. Cleanup uses an uncancelled context so resources are freed
// even when the context supplied to Close has already expired.
func (m *verifier) Close(ctx context.Context) error {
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
	})
	return m.closeErr
}

// with grants exclusive ownership of an instance for one call. Errors, traps,
// cancellation, and panics discard the instance instead of returning it to idle.
func (m *verifier) with(ctx context.Context, fn func(*verifierInstance) error) (err error) {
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
	var inst *verifierInstance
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
		if healthy && !m.closed && ctx.Err() == nil && !inst.IsClosed() {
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
		var generated *server.SoteriaServerInstance
		generated, err = m.factory.Instantiate(ctx)
		if err == nil {
			inst = &verifierInstance{SoteriaServerInstance: generated}
		}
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

func (v *verifier) Verify(ctx context.Context, proof server.ProofInput) (ok bool, err error) {
	err = v.with(ctx, func(i *verifierInstance) error { var e error; ok, e = i.Verify(ctx, proof); return e })
	return
}
func (v *verifier) VerifyBest(ctx context.Context, proof server.ProofInput) (credit float64, err error) {
	err = v.with(ctx, func(i *verifierInstance) error { var e error; credit, e = i.VerifyBest(ctx, proof); return e })
	return
}
func (v *verifier) Fingerprint(ctx context.Context) (fp uint64, err error) {
	err = v.with(ctx, func(i *verifierInstance) error { var e error; fp, e = i.Fingerprint(ctx); return e })
	return
}

// The worlds share WIT records but Gravity emits separate Go packages. This
// conversion connects those generated types without a serialization round trip.
func clientInput(p *Params) client.ChallengeInput {
	return client.ChallengeInput{
		Seed: p.Seed, Challenge: p.Challenge,
		Params: client.Params{
			Gadgets: p.Params.Gadgets, Mix: client.Mix(p.Params.Mix),
			Scratchpad: p.Params.Scratchpad, Threshold: p.Params.Threshold,
			Solutions: p.Params.Solutions, Chained: p.Params.Chained,
			Fold: p.Params.Fold, Fill: p.Params.Fill, Block: p.Params.Block,
		},
	}
}
