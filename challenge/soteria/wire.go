package soteria

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
)

// These mirror soteria::wire. The layout is pinned by request_layout_is_stable
// on the Rust side.
const (
	headerSize = 84

	// The Go encoder and form parser implement this proof layout.
	wireSemanticsVersion uint32 = 2

	flagChained = 1 << 0
	flagFold    = 1 << 1
	flagFill    = 1 << 2

	// flagBlockShift positions Params::block (log2 nonces per program)
	// in bits 8..16 of the flags.
	flagBlockShift = 8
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

// MaxDifficulty retains the original 33-bit work limit. Threshold solving
// continues in a fresh epoch when a 32-bit nonce space has no solution.
const MaxDifficulty = 31 + solutionBits

// Proof selects one nonce in an independently derived epoch of a sub-challenge.
type Proof struct {
	Epoch uint32
	Nonce uint32
}

var (
	ErrDifficulty = errors.New("soteria: difficulty out of range")
	ErrRandomData = errors.New("soteria: random data is too short")
)

// minRandomData is the least random data NewParams accepts: 128 bits.
const minRandomData = 16

// Params are the per-challenge knobs sent to the modules. Everything but
// Threshold and the block size uses the Rust defaults
// (gadgets::Params::default).
type Params struct {
	Seed       uint64
	Gadgets    uint32
	Mix        [6]uint32 // alu, taps, float, memory, lanes, sha
	Scratchpad uint32
	Threshold  uint32
	Solutions  uint32
	Flags      uint32
	Challenge  [32]byte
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

	p := &Params{
		Seed:       binary.LittleEndian.Uint64(h[:8]),
		Gadgets:    32,
		Mix:        [6]uint32{8, 3, 2, 3, 2, 1},
		Scratchpad: 1 << 14,
		Threshold:  t,
		Solutions:  1 << solutionBits,
		Flags:      flagChained | flagFold | flagFill | blockBits<<flagBlockShift,
	}
	copy(p.Challenge[:], h[32:64])

	return p, nil
}

// Request encodes epoch-zero nonces in the soteria::wire layout.
// Use RequestProofs to preserve epochs returned by a threshold solver.
func (p *Params) Request(nonces []uint32) []byte {
	proofs := make([]Proof, len(nonces))
	for i, nonce := range nonces {
		proofs[i].Nonce = nonce
	}
	return p.RequestProofs(proofs)
}

// RequestProofs encodes (epoch, nonce) pairs after the shared request header.
func (p *Params) RequestProofs(proofs []Proof) []byte {
	b := make([]byte, headerSize, headerSize+8*len(proofs))
	le := binary.LittleEndian

	le.PutUint64(b[0:], p.Seed)
	le.PutUint32(b[8:], p.Gadgets)
	for i, w := range p.Mix {
		le.PutUint32(b[12+4*i:], w)
	}
	le.PutUint32(b[36:], p.Scratchpad)
	le.PutUint32(b[40:], p.Threshold)
	le.PutUint32(b[44:], p.Solutions)
	le.PutUint32(b[48:], p.Flags)
	copy(b[52:], p.Challenge[:])

	for _, proof := range proofs {
		b = le.AppendUint32(b, proof.Epoch)
		b = le.AppendUint32(b, proof.Nonce)
	}

	return b
}
