package tfhe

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
func (e *PublicEncryptor[T]) EncryptFFTGLWEPlaintext(pt GLWEPlaintext[T]) FFTGLWECiphertext[T] {
	ctOut := NewFFTGLWECiphertext(e.Params)
	e.EncryptFFTGLWEPlaintextTo(ctOut, pt)
	return ctOut
}

// EncryptFFTGLWEPlaintextTo encrypts GLWE plaintext to FFTGLWE ciphertext and writes it to ctOut.
func (e *PublicEncryptor[T]) EncryptFFTGLWEPlaintextTo(ctOut FFTGLWECiphertext[T], pt GLWEPlaintext[T]) {
	e.EncryptGLWEPlaintextTo(e.buf.ctGLWE, pt)
	e.FwdFFTGLWECiphertextTo(ctOut, e.buf.ctGLWE)
}
