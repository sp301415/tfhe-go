package xtfhe

import (
	"math"
	"sort"

	"github.com/sp301415/tfhe-go/math/csprng"
	"github.com/sp301415/tfhe-go/math/num"
	"github.com/sp301415/tfhe-go/math/poly"
)

const (
	// GaussianTailCut is the tail cut for the Gaussian sampler.
	// Essentially, for a Gaussian variable x,
	// center - tailCut * stdDev <= x <= center + tailCut * stdDev
	// with overwhelming probability.
	GaussianTailCut = 12
)

// CDTSampler samples from a discrete Gaussian distribution
// with a fixed center and standard deviation.
type CDTSampler[T num.Integer] struct {
	baseSampler *csprng.UniformSampler[uint64]

	center float64
	stdDev float64

	table  []uint64 // Inclusive lower bound of each bucket.
	offset int64
}

// NewCDTSampler creates a new [CDTSampler].
// Panics if stdDev is not positive and finite.
func NewCDTSampler[T num.Integer](center float64, stdDev float64) *CDTSampler[T] {
	if !(stdDev > 0) || math.IsInf(stdDev, 1) {
		panic("standard deviation must be positive and finite")
	}

	cFloor := math.Floor(center)
	cFrac := center - cFloor

	tailLo := int64(math.Floor(cFrac - GaussianTailCut*stdDev))
	tailHi := int64(math.Ceil(cFrac + GaussianTailCut*stdDev))
	tableSize := tailHi - tailLo + 1

	cRound := math.Round(cFrac)
	tablePre := make([]float64, tableSize)
	total := 0.0
	for i := range tablePre {
		x := float64(tailLo + int64(i))
		delta := (x - cRound) * (x + cRound - 2*cFrac) // (x-cFrac)^2 - (cRound-cFrac)^2
		tablePre[i] = total
		total += math.Exp(-0.5 * (delta / stdDev) / stdDev)
	}

	table := make([]uint64, 0, len(tablePre))
	for i := range tablePre {
		frac := tablePre[i] / total
		if frac >= 1 {
			break
		}
		table = append(table, uint64(frac*0x1p64))
	}

	return &CDTSampler[T]{
		baseSampler: csprng.NewUniformSampler[uint64](),

		center: center,
		stdDev: stdDev,

		table:  table,
		offset: tailLo + int64(cFloor),
	}
}

// Center returns the center of the Gaussian distribution.
func (s *CDTSampler[T]) Center() float64 {
	return s.center
}

// StdDev returns the standard deviation of the Gaussian distribution.
func (s *CDTSampler[T]) StdDev() float64 {
	return s.stdDev
}

// Sample samples from the discrete Gaussian distribution.
func (s *CDTSampler[T]) Sample() T {
	r := s.baseSampler.Sample()

	x := sort.Search(len(s.table), func(i int) bool {
		return s.table[i] > r
	}) - 1

	return T(int64(x) + s.offset)
}

// SampleVecTo samples Gaussian values and writes it to vOut.
func (s *CDTSampler[T]) SampleVecTo(vOut []T) {
	for i := range vOut {
		vOut[i] = s.Sample()
	}
}

// SamplePolyTo samples Gaussian values and writes it to pOut.
func (s *CDTSampler[T]) SamplePolyTo(pOut poly.Poly[T]) {
	s.SampleVecTo(pOut.Coeffs)
}

// SamplePolyAddTo samples Gaussian values and adds to pOut.
func (s *CDTSampler[T]) SamplePolyAddTo(pOut poly.Poly[T]) {
	for i := range pOut.Coeffs {
		pOut.Coeffs[i] += s.Sample()
	}
}

// SamplePolySubTo samples Gaussian values and subtracts from pOut.
func (s *CDTSampler[T]) SamplePolySubTo(pOut poly.Poly[T]) {
	for i := range pOut.Coeffs {
		pOut.Coeffs[i] -= s.Sample()
	}
}
