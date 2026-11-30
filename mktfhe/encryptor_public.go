package mktfhe

import (
	"github.com/sp301415/tfhe-go/tfhe"
)

// PublicEncryptor is a multi-key variant of [tfhe.PublicEncryptor].
type PublicEncryptor[T tfhe.TorusInt] struct {
	// Encoder is an embedded Encoder for this PublicEncryptor.
	*tfhe.Encoder[T]
	// GLWETransformer is an embedded GLWETransformer for this PublicEncryptor.
	*GLWETransformer[T]
	// SubEncryptor is a single-key PublicEncryptor for this PublicEncryptor.
	SubEncryptor *tfhe.PublicEncryptor[T]

	// Params is the parameter set for this PublicEncryptor.
	Params Parameters[T]
	// Index is the index of the party.
	Index int

	// PublicKey is the public key for this PublicEncryptor.
	PublicKey tfhe.PublicKey[T]

	buf publicEncryptorBuffer[T]
}

// publicEncryptorBuffer is a buffer for public encryption.
type publicEncryptorBuffer[T tfhe.TorusInt] struct {
	// ptGLWE is a GLWE plaintext.
	ptGLWE tfhe.GLWEPlaintext[T]
	// ctGLWE is a GLWE ciphertext.
	ctGLWE GLWECiphertext[T]

	// ctSubLWE is a single-key LWE ciphertext.
	ctSubLWE tfhe.LWECiphertext[T]
	// ctSubGLWE is a single-key GLWE ciphertext.
	ctSubGLWE tfhe.GLWECiphertext[T]
}

// NewPublicEncryptor creates a new [PublicEncryptor].
//
// Panics if idx is outside [0, PartyCount).
func NewPublicEncryptor[T tfhe.TorusInt](params Parameters[T], idx int, publicKey tfhe.PublicKey[T]) *PublicEncryptor[T] {
	if idx < 0 || idx >= params.partyCount {
		panic("party index out of range")
	}

	return &PublicEncryptor[T]{
		Encoder:         tfhe.NewEncoder(params.subParams),
		GLWETransformer: NewGLWETransformer[T](params.PolyRank()),
		SubEncryptor:    tfhe.NewPublicEncryptor(params.subParams, publicKey),

		Params: params,
		Index:  idx,

		PublicKey: publicKey,

		buf: newPublicEncryptorBuffer(params),
	}
}

// newPublicEncryptorBuffer creates a new [publicEncryptorBuffer].
func newPublicEncryptorBuffer[T tfhe.TorusInt](params Parameters[T]) publicEncryptorBuffer[T] {
	return publicEncryptorBuffer[T]{
		ptGLWE: tfhe.NewGLWEPlaintext(params.subParams),
		ctGLWE: NewGLWECiphertext(params),

		ctSubLWE:  tfhe.NewLWECiphertext(params.subParams),
		ctSubGLWE: tfhe.NewGLWECiphertext(params.subParams),
	}
}

// SafeCopy returns a thread-safe copy.
func (e *PublicEncryptor[T]) SafeCopy() *PublicEncryptor[T] {
	return &PublicEncryptor[T]{
		Encoder:         e.Encoder,
		GLWETransformer: e.GLWETransformer.SafeCopy(),
		SubEncryptor:    e.SubEncryptor.SafeCopy(),

		Params: e.Params,
		Index:  e.Index,

		PublicKey: e.PublicKey,

		buf: newPublicEncryptorBuffer(e.Params),
	}
}

// EncryptLWE encodes and encrypts integer message to LWE ciphertext.
func (e *PublicEncryptor[T]) EncryptLWE(message int) LWECiphertext[T] {
	return e.EncryptLWEPlaintext(e.EncodeLWE(message))
}

// EncryptLWETo encodes and encrypts integer message to LWE ciphertext and writes it to ctOut.
func (e *PublicEncryptor[T]) EncryptLWETo(ctOut LWECiphertext[T], message int) {
	e.EncryptLWEPlaintextTo(ctOut, e.EncodeLWE(message))
}

// EncryptLWEPlaintext encrypts LWE plaintext to LWE ciphertext.
func (e *PublicEncryptor[T]) EncryptLWEPlaintext(pt tfhe.LWEPlaintext[T]) LWECiphertext[T] {
	ctOut := NewLWECiphertext(e.Params)
	e.EncryptLWEPlaintextTo(ctOut, pt)
	return ctOut
}

// EncryptLWEPlaintextTo encrypts LWE plaintext to LWE ciphertext and writes it to ctOut.
func (e *PublicEncryptor[T]) EncryptLWEPlaintextTo(ctOut LWECiphertext[T], pt tfhe.LWEPlaintext[T]) {
	ctOut.Value[0] = pt.Value
	e.EncryptLWEBody(ctOut)
}

// EncryptLWEBody encrypts the value in the body of LWE ciphertext and overrides it.
func (e *PublicEncryptor[T]) EncryptLWEBody(ct LWECiphertext[T]) {
	e.buf.ctSubLWE.Value[0] = ct.Value[0]
	e.SubEncryptor.EncryptLWEBody(e.buf.ctSubLWE)

	ct.Clear()
	ct.CopyFromSubKey(e.buf.ctSubLWE, e.Index)
}

// EncryptGLWE encodes and encrypts integer messages to GLWE ciphertext.
func (e *PublicEncryptor[T]) EncryptGLWE(messages []int) GLWECiphertext[T] {
	ctOut := NewGLWECiphertext(e.Params)
	e.EncryptGLWETo(ctOut, messages)
	return ctOut
}

// EncryptGLWETo encodes and encrypts integer messages to GLWE ciphertext and writes it to ctOut.
func (e *PublicEncryptor[T]) EncryptGLWETo(ctOut GLWECiphertext[T], messages []int) {
	e.EncryptGLWEPlaintextTo(ctOut, e.EncodeGLWE(messages))
}

// EncryptGLWEPlaintext encrypts GLWE plaintext to GLWE ciphertext.
func (e *PublicEncryptor[T]) EncryptGLWEPlaintext(pt tfhe.GLWEPlaintext[T]) GLWECiphertext[T] {
	ctOut := NewGLWECiphertext(e.Params)
	e.EncryptGLWEPlaintextTo(ctOut, pt)
	return ctOut
}

// EncryptGLWEPlaintextTo encrypts GLWE plaintext to GLWE ciphertext and writes it to ctOut.
func (e *PublicEncryptor[T]) EncryptGLWEPlaintextTo(ctOut GLWECiphertext[T], pt tfhe.GLWEPlaintext[T]) {
	ctOut.Value[0].CopyFrom(pt.Value)
	e.EncryptGLWEBody(ctOut)
}

// EncryptGLWEBody encrypts the value in the body of GLWE ciphertext and overrides it.
// This avoids the need for most buffers.
func (e *PublicEncryptor[T]) EncryptGLWEBody(ct GLWECiphertext[T]) {
	e.buf.ctSubGLWE.Value[0].CopyFrom(ct.Value[0])
	e.SubEncryptor.EncryptGLWEBody(e.buf.ctSubGLWE)

	ct.Clear()
	ct.CopyFromSubKey(e.buf.ctSubGLWE, e.Index)
}

// EncryptFFTGLWE encodes and encrypts integer messages to FFTGLWE ciphertext.
func (e *PublicEncryptor[T]) EncryptFFTGLWE(messages []int) FFTGLWECiphertext[T] {
	ctOut := NewFFTGLWECiphertext(e.Params)
	e.EncryptFFTGLWETo(ctOut, messages)
	return ctOut
}

// EncryptFFTGLWETo encodes and encrypts integer messages to FFTGLWE ciphertext and writes it to ctOut.
func (e *PublicEncryptor[T]) EncryptFFTGLWETo(ctOut FFTGLWECiphertext[T], messages []int) {
	e.EncodeGLWETo(e.buf.ptGLWE, messages)
	e.EncryptFFTGLWEPlaintextTo(ctOut, e.buf.ptGLWE)
}

// EncryptFFTGLWEPlaintext encrypts GLWE plaintext to FFTGLWE ciphertext.
func (e *PublicEncryptor[T]) EncryptFFTGLWEPlaintext(pt tfhe.GLWEPlaintext[T]) FFTGLWECiphertext[T] {
	ctOut := NewFFTGLWECiphertext(e.Params)
	e.EncryptFFTGLWEPlaintextTo(ctOut, pt)
	return ctOut
}

// EncryptFFTGLWEPlaintextTo encrypts GLWE plaintext to FFTGLWE ciphertext and writes it to ctOut.
func (e *PublicEncryptor[T]) EncryptFFTGLWEPlaintextTo(ctOut FFTGLWECiphertext[T], pt tfhe.GLWEPlaintext[T]) {
	e.EncryptGLWEPlaintextTo(e.buf.ctGLWE, pt)
	e.FwdFFTGLWECiphertextTo(ctOut, e.buf.ctGLWE)
}
