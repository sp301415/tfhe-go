package poly

import "github.com/sp301415/tfhe-go/math/num"

// MulPoly returns p0 * p1.
func (e *Evaluator[T]) MulPoly(p0, p1 Poly[T]) Poly[T] {
	pOut := e.NewPoly()
	e.MulPolyTo(pOut, p0, p1)
	return pOut
}

// MulPolyTo computes pOut = p0 * p1.
func (e *Evaluator[T]) MulPolyTo(pOut, p0, p1 Poly[T]) {
	checkLength(e.rank, len(pOut.Coeffs), len(p0.Coeffs), len(p1.Coeffs))

	splitBits, splitCount := splitParameters[T](e.rank)

	if splitCount == 1 {
		e.FwdFFTTo(e.buf.fpSplit[0], p0)
		e.FwdFFTTo(e.buf.fpInv, p1)
		e.MulFFTPolyTo(e.buf.fpSplit[0], e.buf.fpSplit[0], e.buf.fpInv)
		e.InvFFTToUnsafe(pOut, e.buf.fpSplit[0])
		return
	}

	var splitChunk T = 1 << splitBits
	splitMask := splitChunk - 1

	fpMulSplit := e.buf.fpMulSplit
	for i := range fpMulSplit {
		splitLowBits := i * int(splitBits)
		if num.IsSigned[T]() {
			var splitLow T = 1 << splitLowBits
			for j, c := range p1.Coeffs {
				e.buf.pSplit.Coeffs[j] = (c / splitLow) % splitChunk
			}
		} else {
			for j, c := range p1.Coeffs {
				e.buf.pSplit.Coeffs[j] = (c >> splitLowBits) & splitMask
			}
		}
		e.FwdFFTTo(e.buf.fpSplit[i], e.buf.pSplit)
		fpMulSplit[i].Clear()
	}

	for i := 0; i < splitCount; i++ {
		splitLowBits := i * int(splitBits)
		if num.IsSigned[T]() {
			var splitLow T = 1 << splitLowBits
			for j, c := range p0.Coeffs {
				e.buf.pSplit.Coeffs[j] = (c / splitLow) % splitChunk
			}
		} else {
			for j, c := range p0.Coeffs {
				e.buf.pSplit.Coeffs[j] = (c >> splitLowBits) & splitMask
			}
		}
		e.FwdFFTTo(e.buf.fp, e.buf.pSplit)
		for j := 0; j < splitCount-i; j++ {
			e.MulAddFFTPolyTo(fpMulSplit[i+j], e.buf.fp, e.buf.fpSplit[j])
		}
	}

	e.InvFFTToUnsafe(pOut, fpMulSplit[0])
	for i := 1; i < splitCount; i++ {
		e.InvFFTToUnsafe(e.buf.pSplit, fpMulSplit[i])
		splitLowBits := i * int(splitBits)
		for j := 0; j < e.rank; j++ {
			pOut.Coeffs[j] += e.buf.pSplit.Coeffs[j] << splitLowBits
		}
	}
}

// MulAddPolyTo computes pOut += p0 * p1.
func (e *Evaluator[T]) MulAddPolyTo(pOut, p0, p1 Poly[T]) {
	checkLength(e.rank, len(pOut.Coeffs), len(p0.Coeffs), len(p1.Coeffs))

	splitBits, splitCount := splitParameters[T](e.rank)

	if splitCount == 1 {
		e.FwdFFTTo(e.buf.fpSplit[0], p0)
		e.FwdFFTTo(e.buf.fpInv, p1)
		e.MulFFTPolyTo(e.buf.fpSplit[0], e.buf.fpSplit[0], e.buf.fpInv)
		e.InvFFTAddToUnsafe(pOut, e.buf.fpSplit[0])
		return
	}

	var splitChunk T = 1 << splitBits
	splitMask := splitChunk - 1

	fpMulSplit := e.buf.fpMulSplit
	for i := range fpMulSplit {
		splitLowBits := i * int(splitBits)
		if num.IsSigned[T]() {
			var splitLow T = 1 << splitLowBits
			for j, c := range p1.Coeffs {
				e.buf.pSplit.Coeffs[j] = (c / splitLow) % splitChunk
			}
		} else {
			for j, c := range p1.Coeffs {
				e.buf.pSplit.Coeffs[j] = (c >> splitLowBits) & splitMask
			}
		}
		e.FwdFFTTo(e.buf.fpSplit[i], e.buf.pSplit)
		fpMulSplit[i].Clear()
	}

	for i := 0; i < splitCount; i++ {
		splitLowBits := i * int(splitBits)
		if num.IsSigned[T]() {
			var splitLow T = 1 << splitLowBits
			for j, c := range p0.Coeffs {
				e.buf.pSplit.Coeffs[j] = (c / splitLow) % splitChunk
			}
		} else {
			for j, c := range p0.Coeffs {
				e.buf.pSplit.Coeffs[j] = (c >> splitLowBits) & splitMask
			}
		}
		e.FwdFFTTo(e.buf.fp, e.buf.pSplit)
		for j := 0; j < splitCount-i; j++ {
			e.MulAddFFTPolyTo(fpMulSplit[i+j], e.buf.fp, e.buf.fpSplit[j])
		}
	}

	e.InvFFTAddToUnsafe(pOut, fpMulSplit[0])
	for i := 1; i < splitCount; i++ {
		e.InvFFTToUnsafe(e.buf.pSplit, fpMulSplit[i])
		splitLowBits := i * int(splitBits)
		for j := 0; j < e.rank; j++ {
			pOut.Coeffs[j] += e.buf.pSplit.Coeffs[j] << splitLowBits
		}
	}
}

// MulSubPolyTo computes pOut -= p0 * p1.
func (e *Evaluator[T]) MulSubPolyTo(pOut, p0, p1 Poly[T]) {
	checkLength(e.rank, len(pOut.Coeffs), len(p0.Coeffs), len(p1.Coeffs))

	splitBits, splitCount := splitParameters[T](e.rank)

	if splitCount == 1 {
		e.FwdFFTTo(e.buf.fpSplit[0], p0)
		e.FwdFFTTo(e.buf.fpInv, p1)
		e.MulFFTPolyTo(e.buf.fpSplit[0], e.buf.fpSplit[0], e.buf.fpInv)
		e.InvFFTSubToUnsafe(pOut, e.buf.fpSplit[0])
		return
	}

	var splitChunk T = 1 << splitBits
	splitMask := splitChunk - 1

	fpMulSplit := e.buf.fpMulSplit
	for i := range fpMulSplit {
		splitLowBits := i * int(splitBits)
		if num.IsSigned[T]() {
			var splitLow T = 1 << splitLowBits
			for j, c := range p1.Coeffs {
				e.buf.pSplit.Coeffs[j] = (c / splitLow) % splitChunk
			}
		} else {
			for j, c := range p1.Coeffs {
				e.buf.pSplit.Coeffs[j] = (c >> splitLowBits) & splitMask
			}
		}
		e.FwdFFTTo(e.buf.fpSplit[i], e.buf.pSplit)
		fpMulSplit[i].Clear()
	}

	for i := 0; i < splitCount; i++ {
		splitLowBits := i * int(splitBits)
		if num.IsSigned[T]() {
			var splitLow T = 1 << splitLowBits
			for j, c := range p0.Coeffs {
				e.buf.pSplit.Coeffs[j] = (c / splitLow) % splitChunk
			}
		} else {
			for j, c := range p0.Coeffs {
				e.buf.pSplit.Coeffs[j] = (c >> splitLowBits) & splitMask
			}
		}
		e.FwdFFTTo(e.buf.fp, e.buf.pSplit)
		for j := 0; j < splitCount-i; j++ {
			e.MulAddFFTPolyTo(fpMulSplit[i+j], e.buf.fp, e.buf.fpSplit[j])
		}
	}

	e.InvFFTSubToUnsafe(pOut, fpMulSplit[0])
	for i := 1; i < splitCount; i++ {
		e.InvFFTToUnsafe(e.buf.pSplit, fpMulSplit[i])
		splitLowBits := i * int(splitBits)
		for j := 0; j < e.rank; j++ {
			pOut.Coeffs[j] -= e.buf.pSplit.Coeffs[j] << splitLowBits
		}
	}
}

// ShortFFTPolyMulPoly returns fpShort * p, under the assumption that fpShort is a short polynomial.
// (i.e., all coefficients are bounded by [ShortLogBound] bits.)
// This is faster than [Evaluator.MulPoly], and the result is exact unlike [Evaluator.FFTPolyMulPoly].
func (e *Evaluator[T]) ShortFFTPolyMulPoly(p Poly[T], fpShort FFTPoly) Poly[T] {
	pOut := e.NewPoly()
	e.ShortFFTPolyMulPolyTo(pOut, p, fpShort)
	return pOut
}

// ShortFFTPolyMulPolyTo computes pOut = fpShort * p, under the assumption that fpShort is a short polynomial.
// (i.e., all coefficients are bounded by [ShortLogBound] bits.)
// This is faster than [Evaluator.MulPolyTo], and the result is exact unlike [Evaluator.FFTPolyMulPolyTo].
func (e *Evaluator[T]) ShortFFTPolyMulPolyTo(pOut, p Poly[T], fpShort FFTPoly) {
	checkLength(e.rank, len(pOut.Coeffs), len(p.Coeffs), len(fpShort.Coeffs))

	splitBits, splitCount := splitParamsShort[T](e.rank)

	if splitCount == 1 {
		e.FwdFFTTo(e.buf.fpSplit[0], p)
		e.MulFFTPolyTo(e.buf.fpSplit[0], e.buf.fpSplit[0], fpShort)
		e.InvFFTToUnsafe(pOut, e.buf.fpSplit[0])
		return
	}

	if num.IsSigned[T]() {
		var splitChunk T = 1 << splitBits
		for i := 0; i < splitCount; i++ {
			var splitLow T = 1 << (i * int(splitBits))
			for j := 0; j < e.rank; j++ {
				e.buf.pSplit.Coeffs[j] = (p.Coeffs[j] / splitLow) % splitChunk
			}
			e.FwdFFTTo(e.buf.fpSplit[i], e.buf.pSplit)
			e.MulFFTPolyTo(e.buf.fpSplit[i], e.buf.fpSplit[i], fpShort)
		}
	} else {
		var splitMask T = 1<<splitBits - 1
		for i := 0; i < splitCount; i++ {
			splitLowBits := i * int(splitBits)
			for j := 0; j < e.rank; j++ {
				e.buf.pSplit.Coeffs[j] = (p.Coeffs[j] >> splitLowBits) & splitMask
			}
			e.FwdFFTTo(e.buf.fpSplit[i], e.buf.pSplit)
			e.MulFFTPolyTo(e.buf.fpSplit[i], e.buf.fpSplit[i], fpShort)
		}
	}

	e.InvFFTToUnsafe(pOut, e.buf.fpSplit[0])
	for i := 1; i < splitCount; i++ {
		e.InvFFTToUnsafe(e.buf.pSplit, e.buf.fpSplit[i])
		splitLowBits := i * int(splitBits)
		for j := 0; j < e.rank; j++ {
			pOut.Coeffs[j] += e.buf.pSplit.Coeffs[j] << splitLowBits
		}
	}
}

// ShortFFTPolyMulAddPolyTo computes pOut += fpShort * p, under the assumption that fpShort is a short polynomial.
// (i.e., all coefficients are bounded by [ShortLogBound] bits.)
// This is faster than [Evaluator.MulAddPolyTo], and the result is exact unlike [Evaluator.FFTPolyMulAddPolyTo].
func (e *Evaluator[T]) ShortFFTPolyMulAddPolyTo(pOut, p Poly[T], fpShort FFTPoly) {
	checkLength(e.rank, len(pOut.Coeffs), len(p.Coeffs), len(fpShort.Coeffs))

	splitBits, splitCount := splitParamsShort[T](e.rank)

	if splitCount == 1 {
		e.FwdFFTTo(e.buf.fpSplit[0], p)
		e.MulFFTPolyTo(e.buf.fpSplit[0], e.buf.fpSplit[0], fpShort)
		e.InvFFTAddToUnsafe(pOut, e.buf.fpSplit[0])
		return
	}

	if num.IsSigned[T]() {
		var splitChunk T = 1 << splitBits
		for i := 0; i < splitCount; i++ {
			var splitLow T = 1 << (i * int(splitBits))
			for j := 0; j < e.rank; j++ {
				e.buf.pSplit.Coeffs[j] = (p.Coeffs[j] / splitLow) % splitChunk
			}
			e.FwdFFTTo(e.buf.fpSplit[i], e.buf.pSplit)
			e.MulFFTPolyTo(e.buf.fpSplit[i], e.buf.fpSplit[i], fpShort)
		}
	} else {
		var splitMask T = 1<<splitBits - 1
		for i := 0; i < splitCount; i++ {
			splitLowBits := i * int(splitBits)
			for j := 0; j < e.rank; j++ {
				e.buf.pSplit.Coeffs[j] = (p.Coeffs[j] >> splitLowBits) & splitMask
			}
			e.FwdFFTTo(e.buf.fpSplit[i], e.buf.pSplit)
			e.MulFFTPolyTo(e.buf.fpSplit[i], e.buf.fpSplit[i], fpShort)
		}
	}

	e.InvFFTAddToUnsafe(pOut, e.buf.fpSplit[0])
	for i := 1; i < splitCount; i++ {
		e.InvFFTToUnsafe(e.buf.pSplit, e.buf.fpSplit[i])
		splitLowBits := i * int(splitBits)
		for j := 0; j < e.rank; j++ {
			pOut.Coeffs[j] += e.buf.pSplit.Coeffs[j] << splitLowBits
		}
	}
}

// ShortFFTPolyMulSubPolyTo computes pOut -= fpShort * p, under the assumption that fpShort is a short polynomial.
// (i.e., all coefficients are bounded by [ShortLogBound] bits.)
// This is faster than [Evaluator.MulSubPolyTo], and the result is exact unlike [Evaluator.FFTPolyMulSubPolyTo].
func (e *Evaluator[T]) ShortFFTPolyMulSubPolyTo(pOut, p Poly[T], fpShort FFTPoly) {
	checkLength(e.rank, len(pOut.Coeffs), len(p.Coeffs), len(fpShort.Coeffs))

	splitBits, splitCount := splitParamsShort[T](e.rank)

	if splitCount == 1 {
		e.FwdFFTTo(e.buf.fpSplit[0], p)
		e.MulFFTPolyTo(e.buf.fpSplit[0], e.buf.fpSplit[0], fpShort)
		e.InvFFTSubToUnsafe(pOut, e.buf.fpSplit[0])
		return
	}

	if num.IsSigned[T]() {
		var splitChunk T = 1 << splitBits
		for i := 0; i < splitCount; i++ {
			var splitLow T = 1 << (i * int(splitBits))
			for j := 0; j < e.rank; j++ {
				e.buf.pSplit.Coeffs[j] = (p.Coeffs[j] / splitLow) % splitChunk
			}
			e.FwdFFTTo(e.buf.fpSplit[i], e.buf.pSplit)
			e.MulFFTPolyTo(e.buf.fpSplit[i], e.buf.fpSplit[i], fpShort)
		}
	} else {
		var splitMask T = 1<<splitBits - 1
		for i := 0; i < splitCount; i++ {
			splitLowBits := i * int(splitBits)
			for j := 0; j < e.rank; j++ {
				e.buf.pSplit.Coeffs[j] = (p.Coeffs[j] >> splitLowBits) & splitMask
			}
			e.FwdFFTTo(e.buf.fpSplit[i], e.buf.pSplit)
			e.MulFFTPolyTo(e.buf.fpSplit[i], e.buf.fpSplit[i], fpShort)
		}
	}

	e.InvFFTSubToUnsafe(pOut, e.buf.fpSplit[0])
	for i := 1; i < splitCount; i++ {
		e.InvFFTToUnsafe(e.buf.pSplit, e.buf.fpSplit[i])
		splitLowBits := i * int(splitBits)
		for j := 0; j < e.rank; j++ {
			pOut.Coeffs[j] -= e.buf.pSplit.Coeffs[j] << splitLowBits
		}
	}
}
