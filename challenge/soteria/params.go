package soteria

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/Xe/soteria/challenge/soteria/internal/server"
)

// blockBits is log2 of the nonces that share a program. Building a program
// costs about half a batch (2 attempts), so 256-nonce blocks add about 1% to
// an honest client, while an attacker who compiles programs has to compile
// one every 256 nonces instead of once per challenge.
const blockBits = 8

// Solutions per challenge. More solutions at a higher threshold is the same
// expected work with less variance, which matters for slow phones.
const solutionBits = 2 // log2(4 solutions)

// Phones (see classify) find 2 solutions at difficulty - phoneDifficultyCut:
// a sixteenth of the expected attempts. Fewer solutions widens the spread of
// solve times, which the smaller total more than pays for.
const (
	phoneSolutionBits  = 1 // log2(2 solutions)
	phoneDifficultyCut = 4
)

// MaxDifficulty is the highest difficulty whose per-solution threshold keeps
// at least one bit, so a solution is expected well inside the nonce space.
const MaxDifficulty = 31 + solutionBits

var (
	ErrDifficulty = errors.New("soteria: difficulty out of range")
	ErrRandomData = errors.New("soteria: random data is too short")
)

// minRandomData is the least random data NewParams accepts: 128 bits.
const minRandomData = 16

// Params is the generated WIT challenge record used at the verification boundary.
type Params = server.ChallengeInput

// Proof is one typed solution in a domain-separated nonce epoch.
type Proof = server.Solution

// The Go form parser supports this challenge semantics version.
const supportedSemanticsVersion uint32 = 2

func epochZeroProofs(nonces []uint32) []Proof {
	proofs := make([]Proof, len(nonces))
	for i, nonce := range nonces {
		proofs[i] = Proof{Nonce: nonce}
	}
	return proofs
}

// threshold maps an Anubis difficulty to a per-solution threshold so that
// the expected attempts over all solutions is 2^difficulty. Difficulty is in
// bits, not the sha256 method's hex digits (16^difficulty): one attempt is
// far more work than one SHA-256, so a factor of 16 per step is too coarse.
// Difficulty 4n asks for as many attempts as sha256 difficulty n.
func threshold(difficulty, solutionBits int) (uint32, error) {
	if difficulty < 0 || difficulty > MaxDifficulty {
		return 0, fmt.Errorf("%w: %d not in 0..%d", ErrDifficulty, difficulty, MaxDifficulty)
	}
	bits := difficulty - solutionBits
	if bits <= 0 {
		return ^uint32(0), nil
	}
	return 1 << (32 - bits), nil
}

// NewParams derives a challenge from Anubis' random data (64 bytes from
// issueChallenge). With h = sha512(randomData), the program seed is h[0..8]
// little-endian and the challenge bytes are h[32..64].
func NewParams(randomData []byte, difficulty int) (*Params, error) {
	return newParams(randomData, difficulty, solutionBits)
}

// NewPhoneParams is NewParams for a phone: 2 solutions at difficulty -
// phoneDifficultyCut (at least 0), so a sixteenth of the expected attempts.
// Difficulties above MaxDifficulty are still rejected.
func NewPhoneParams(randomData []byte, difficulty int) (*Params, error) {
	if difficulty > MaxDifficulty {
		return nil, fmt.Errorf("%w: %d not in 0..%d", ErrDifficulty, difficulty, MaxDifficulty)
	}
	return newParams(randomData, PhoneDifficulty(difficulty), phoneSolutionBits)
}

// PhoneDifficulty is the difficulty a phone gets instead of difficulty.
func PhoneDifficulty(difficulty int) int {
	return max(difficulty-phoneDifficultyCut, 0)
}

func newParams(randomData []byte, difficulty, solutionBits int) (*Params, error) {
	if len(randomData) < minRandomData {
		return nil, fmt.Errorf("%w: got %d bytes, want at least %d", ErrRandomData, len(randomData), minRandomData)
	}

	t, err := threshold(difficulty, solutionBits)
	if err != nil {
		return nil, err
	}

	h := sha512.Sum512(randomData)

	return &Params{
		Seed: binary.LittleEndian.Uint64(h[:8]),
		Params: server.Params{
			Gadgets:    32,
			Mix:        server.Mix{Alu: 8, Taps: 3, Float: 2, Memory: 3, Lanes: 2, Sha: 1},
			Scratchpad: 1 << 14,
			Threshold:  t,
			Solutions:  1 << solutionBits,
			Chained:    true, Fold: true, Fill: true, Block: blockBits,
		},
		Challenge: append([]byte(nil), h[32:64]...),
	}, nil
}
