package soteria

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"github.com/Xe/soteria/challenge/soteria/internal/server"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TecharoHQ/anubis/lib/challenge"
)

// Find proofs for chosen epochs by checking short prefixes. Solutions changes
// the required proof count, not the generated program or chained sub-challenges.
// This exercises the real verifier without searching billions of epoch-0 nonces.
func epochProofs(t *testing.T, verifier *verifier, params *Params, epochs []uint32) []Proof {
	t.Helper()
	proofs := make([]Proof, 0, len(epochs))
	for j, epoch := range epochs {
		prefix := *params
		prefix.Params.Solutions = uint32(j + 1)
		proofs = append(proofs, Proof{Epoch: epoch})
		found := false
		for nonce := uint32(0); nonce < 4096; nonce++ {
			proofs[j].Nonce = nonce
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			ok, err := verifier.Verify(ctx, server.ProofInput{Input: prefix, Solutions: proofs})
			cancel()
			if err != nil {
				t.Fatalf("epoch %d nonce %d: %v", epoch, nonce, err)
			}
			if ok {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("no proof found for epoch %d within test budget", epoch)
		}
	}
	return proofs
}

func TestValidateEpochProofs(t *testing.T) {
	i := setup(t)
	if i.semanticsVersion != 2 {
		t.Fatalf("epoch protocol version = %d, want 2", i.semanticsVersion)
	}
	randomData := sha256.Sum256([]byte(t.Name()))
	p, err := NewParams(randomData[:], 8)
	if err != nil {
		t.Fatal(err)
	}
	proofs := epochProofs(t, i.server, p, []uint32{0, 1, 42, ^uint32(0)})
	nonces, epochs := make([]string, len(proofs)), make([]string, len(proofs))
	for j, proof := range proofs {
		nonces[j] = strconv.FormatUint(uint64(proof.Nonce), 10)
		epochs[j] = strconv.FormatUint(uint64(proof.Epoch), 10)
	}
	in := &challenge.ValidateInput{
		Rule:      bot(8),
		Challenge: &challenge.Challenge{ID: "epoch-proof", RandomData: hex.EncodeToString(randomData[:])},
	}
	lg := slog.New(slog.DiscardHandler)
	values := func(epochList string) map[string]string {
		return map[string]string{
			"nonces": strings.Join(nonces, ","), "epochs": epochList,
			"fingerprint": i.fingerprint, "semanticsVersion": "2", "elapsedTime": "42",
		}
	}
	if err := i.Validate(mkRequest(t, values(strings.Join(epochs, ","))), lg, in); err != nil {
		t.Fatalf("nonzero epochs rejected: %v", err)
	}
	for _, tt := range []struct {
		name, epochs string
		want         error
	}{
		{"missing", "", challenge.ErrMissingField},
		{"few", "0,1,42", challenge.ErrInvalidFormat},
		{"many", "0,1,42,4294967295,0", challenge.ErrInvalidFormat},
		{"noninteger", "0,1,42,cat", challenge.ErrInvalidFormat},
		{"negative", "0,1,42,-1", challenge.ErrInvalidFormat},
		{"overflow", "0,1,42,4294967296", challenge.ErrInvalidFormat},
		{"empty element", "0,1,,4294967295", challenge.ErrInvalidFormat},
		{"tampered", "0,1,42,0", challenge.ErrFailed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := i.Validate(mkRequest(t, values(tt.epochs)), lg, in)
			if !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}
}

func TestEpochDifficulty33(t *testing.T) {
	p, err := NewParams([]byte("epoch-difficulty-boundary"), 33)
	if err != nil {
		t.Fatal(err)
	}
	if p.Params.Threshold != 2 || p.Params.Solutions != 4 {
		t.Fatalf("difficulty33 params: threshold=%d solutions=%d", p.Params.Threshold, p.Params.Solutions)
	}
	if _, err := NewParams([]byte("epoch-difficulty-boundary"), 34); !errors.Is(err, ErrDifficulty) {
		t.Fatalf("difficulty34: %v", err)
	}
}
