package soteria

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/Xe/soteria/challenge/soteria/internal/server"
)

func testServerModule(t *testing.T) *verifier {
	t.Helper()
	f, err := factories()
	if err != nil {
		t.Fatal(err)
	}
	m := newVerifier(f.server)
	t.Cleanup(func() {
		if err := m.Close(context.Background()); err != nil {
			t.Error(err)
		}
	})
	return m
}

func TestModuleReusesHealthyVerifier(t *testing.T) {
	m := testServerModule(t)
	var first *verifierInstance
	if err := m.with(t.Context(), func(inst *verifierInstance) error { first = inst; return nil }); err != nil {
		t.Fatal(err)
	}
	if err := m.with(t.Context(), func(inst *verifierInstance) error {
		if inst != first {
			t.Error("healthy verifier instance was not reused")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestModuleAdmissionCancellation(t *testing.T) {
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)
	m := testServerModule(t)
	entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		finished <- m.with(t.Context(), func(*verifierInstance) error { close(entered); <-release; return nil })
	}()
	<-entered
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	err := m.with(ctx, func(*verifierInstance) error { t.Error("admitted beyond concurrency limit"); return nil })
	close(release)
	if e := <-finished; e != nil {
		t.Error(e)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued call = %v, want deadline", err)
	}
}

func TestModuleDiscardsUnhealthyInstances(t *testing.T) {
	for _, mode := range []string{"error", "cancel", "closed", "trap"} {
		t.Run(mode, func(t *testing.T) {
			m := testServerModule(t)
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var first *verifierInstance
			_ = m.with(ctx, func(inst *verifierInstance) error {
				first = inst
				switch mode {
				case "error":
					return errors.New("failed request")
				case "cancel":
					cancel()
				case "closed":
					return inst.Close(context.Background())
				case "trap":
					_, err := inst.Verify(ctx, server.ProofInput{Input: server.ChallengeInput{Challenge: make([]byte, 9<<20)}})
					if err == nil {
						t.Error("expected guest memory-limit trap")
					}
					return err
				}
				return nil
			})
			if !first.IsClosed() {
				t.Error("unhealthy instance left open")
			}
			if err := m.with(t.Context(), func(inst *verifierInstance) error {
				if first == inst {
					t.Error("unhealthy instance reused")
				}
				_, err := inst.Fingerprint(t.Context())
				return err
			}); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestModuleCloseDrainsCallsAndRejectsWaiters(t *testing.T) {
	old := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(old)
	m := testServerModule(t)
	entered, release, finished := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	var inst *verifierInstance
	go func() {
		finished <- m.with(t.Context(), func(i *verifierInstance) error { inst = i; close(entered); <-release; return nil })
	}()
	<-entered
	closed := make(chan error, 1)
	go func() { closed <- m.Close(context.Background()) }()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if err := m.with(ctx, func(*verifierInstance) error { t.Error("call admitted during close"); return nil }); err == nil {
		t.Error("closed module accepted call")
	}
	close(release)
	if err := <-finished; err != nil {
		t.Error(err)
	}
	if err := <-closed; err != nil {
		t.Error(err)
	}
	if !inst.IsClosed() {
		t.Error("active instance leaked on close")
	}
	if err := m.with(t.Context(), func(*verifierInstance) error { t.Error("closed module accepted callback"); return nil }); err == nil {
		t.Error("missing closed error")
	}
}

func TestModuleConcurrentProofIsolation(t *testing.T) {
	m := testServerModule(t)
	type proof struct {
		req     server.ProofInput
		invalid server.ProofInput
	}
	proofs := make([]proof, 6)
	for i := range proofs {
		p, err := NewParams([]byte(fmt.Sprintf("independent-challenge-%d", i)), 8)
		if err != nil {
			t.Fatal(err)
		}
		p.Params.Scratchpad = uint32(1 << (14 + i))
		nonces := solveParams(t, p)
		proofs[i] = proof{server.ProofInput{Input: *p, Solutions: epochZeroProofs(nonces)}, server.ProofInput{Input: *p}}
	}
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			p := proofs[i%len(proofs)]
			for range 4 {
				if ok, err := m.Verify(t.Context(), p.req); err != nil || !ok {
					t.Errorf("valid proof: %v, %v", ok, err)
					return
				}
				if ok, err := m.Verify(t.Context(), p.invalid); ok || err != nil {
					t.Errorf("invalid proof: %v, %v", ok, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestModuleMalformedRequestDiscardsInstance(t *testing.T) {
	m := testServerModule(t)
	var first *verifierInstance
	if err := m.with(t.Context(), func(inst *verifierInstance) error { first = inst; return nil }); err != nil {
		t.Fatal(err)
	}
	var failure *server.ResultError[server.Failure]
	if _, err := m.Verify(t.Context(), server.ProofInput{Input: server.ChallengeInput{Challenge: []byte{1}}}); !errors.As(err, &failure) || failure.Value != server.FailureInvalidChallengeLength {
		t.Fatalf("malformed request: %v", err)
	}
	if !first.IsClosed() {
		t.Error("module error did not discard instance")
	}
	if _, err := m.Fingerprint(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestModuleCancellationAfterReturnDoesNotPoisonReuse(t *testing.T) {
	m := testServerModule(t)
	for range 50 {
		ctx, cancel := context.WithCancel(t.Context())
		if _, err := m.Fingerprint(ctx); err != nil {
			cancel()
			t.Fatal(err)
		}
		cancel()
		if _, err := m.Fingerprint(t.Context()); err != nil {
			t.Fatalf("previous caller cancellation poisoned reuse: %v", err)
		}
	}
}

func TestModuleCancelledWasmCallIsReplaced(t *testing.T) {
	m := testServerModule(t)
	var first *verifierInstance
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	err := m.with(ctx, func(inst *verifierInstance) error {
		first = inst
		cancel()
		_, err := inst.Fingerprint(ctx)
		return err
	})
	if err == nil {
		t.Fatal("cancelled WASM call succeeded")
	}
	if !first.IsClosed() {
		t.Error("cancelled WASM instance left open")
	}
	if _, err := m.Fingerprint(t.Context()); err != nil {
		t.Fatalf("replacement failed: %v", err)
	}
}
