package soteria

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/Xe/soteria/challenge/soteria/internal/client"
	"github.com/Xe/soteria/challenge/soteria/internal/server"
)

func TestJcoGravityInterop(t *testing.T) {
	p, err := NewParams(bytes.Repeat([]byte{7}, 32), 8)
	if err != nil {
		t.Fatal(err)
	}
	p.Seed = 0xfedcba9876543210
	data, err := json.Marshal(pageInput(p))
	if err != nil {
		t.Fatal(err)
	}
	command := exec.CommandContext(t.Context(), "node", "../../tests/component-proof.mjs")
	command.Stdin = bytes.NewReader(data)
	output, err := command.Output()
	if err != nil {
		t.Fatalf("jco: %v (run npm ci and go generate first)\n%s", err, output)
	}
	var js struct {
		Fingerprint string
		Snapshots   []client.Snapshot
		Best        client.Snapshot
	}
	if err := json.Unmarshal(output, &js); err != nil {
		t.Fatal(err)
	}
	if len(js.Snapshots) == 0 {
		t.Fatal("missing jco snapshots")
	}
	factories, err := factories()
	if err != nil {
		t.Fatal(err)
	}
	c, err := factories.client.Instantiate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(t.Context())
	fp, err := c.Fingerprint(t.Context())
	if err != nil || fmt.Sprintf("%016x", fp) != js.Fingerprint {
		t.Fatalf("fingerprint mismatch: %v", err)
	}
	if err := c.StartSolve(t.Context(), clientInput(p)); err != nil {
		t.Fatal(err)
	}
	for n, want := range js.Snapshots {
		progress, err := c.Step(t.Context(), 32)
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.Snapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("step %d: Go=%+v JS=%+v", n, got, want)
		}
		if (progress == client.ProgressDone) != (n == len(js.Snapshots)-1) {
			t.Fatal("completion differs")
		}
	}
	v := newVerifier(factories.server)
	defer v.Close(t.Context())
	proof := server.ProofInput{Input: *p, Solutions: serverSolutions(js.Snapshots[len(js.Snapshots)-1].Solutions)}
	if ok, err := v.Verify(t.Context(), proof); err != nil || !ok {
		t.Fatalf("jco proof rejected: %v", err)
	}
	if err := c.StartSearch(t.Context(), clientInput(p), 16); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Step(t.Context(), 100); err != nil {
		t.Fatal(err)
	}
	got, err := c.Snapshot(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, js.Best) {
		t.Fatal("best-effort snapshots differ")
	}
	proof.Solutions = serverSolutions(js.Best.Solutions)
	credit, err := v.VerifyBest(t.Context(), proof)
	if err != nil || credit != js.Best.Estimate {
		t.Fatalf("credit differs: %v, %v", credit, err)
	}
}

func TestTypedFailuresAndCancellation(t *testing.T) {
	f, err := factories()
	if err != nil {
		t.Fatal(err)
	}
	c, err := f.client.Instantiate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close(t.Context())
	_, err = c.Step(t.Context(), 1)
	var failure *client.ResultError[client.Failure]
	if !errors.As(err, &failure) || failure.Value != client.FailureNoJob {
		t.Fatalf("expected typed no-job: %v", err)
	}
	p, _ := NewParams(bytes.Repeat([]byte{7}, 32), 8)
	bad := clientInput(p)
	bad.Challenge = bad.Challenge[:31]
	if err := c.StartSolve(t.Context(), bad); !errors.As(err, &failure) || failure.Value != client.FailureInvalidChallengeLength {
		t.Fatalf("expected typed length failure: %v", err)
	}
	if err := c.StartSearch(t.Context(), clientInput(p), 16); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if _, err := c.Step(ctx, ^uint32(0)); err == nil || ctx.Err() == nil {
		t.Fatalf("running solve must be interrupted: %v", err)
	}
	if _, err := c.Step(t.Context(), 1); err == nil {
		t.Fatal("cancelled instance must stay closed")
	}
	// Cancellation must not poison the shared factory.
	fresh, err := f.client.Instantiate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer fresh.Close(t.Context())
	if err := fresh.StartSolve(t.Context(), clientInput(p)); err != nil {
		t.Fatal(err)
	}
}

func TestRepeatedTypedCallsAndConcurrentVerification(t *testing.T) {
	f, err := factories()
	if err != nil {
		t.Fatal(err)
	}
	p, _ := NewParams(bytes.Repeat([]byte{9}, 32), 4)
	proof := server.ProofInput{Input: *p, Solutions: epochZeroProofs(solveParams(t, p))}
	s, err := f.server.Instantiate(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close(t.Context())
	// Each leaked VM would consume 4 MiB; the instance is capped at 8 MiB.
	for range 256 {
		if ok, err := s.Verify(t.Context(), proof); err != nil || !ok {
			t.Fatalf("repeated call: %v", err)
		}
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			v := newVerifier(f.server)
			defer v.Close(t.Context())
			for range 8 {
				if ok, err := v.Verify(t.Context(), proof); err != nil || !ok {
					t.Errorf("concurrent verify: %v", err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func serverSolutions(solutions []client.Solution) []server.Solution {
	result := make([]server.Solution, len(solutions))
	for j, solution := range solutions {
		result[j] = server.Solution(solution)
	}
	return result
}
