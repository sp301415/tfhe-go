package csprng_test

import (
	"math"
	"testing"

	"github.com/sp301415/tfhe-go/math/csprng"
	"github.com/sp301415/tfhe-go/math/vec"
	"github.com/stretchr/testify/assert"
)

func meanStdDev(v []float64) (mean, stdDev float64) {
	sum := 0.0
	for _, x := range v {
		sum += x
	}

	mean = sum / float64(len(v))

	variance := 0.0
	for _, x := range v {
		variance += (x - mean) * (x - mean)
	}
	stdDev = math.Sqrt(variance / float64(len(v)-1))

	return
}

func TestGaussianSampler(t *testing.T) {
	mean := 0.0
	sigma := math.Exp2(16)

	gs := csprng.NewGaussianSamplerWithSeed[int64]([]byte{})
	samples := make([]int64, 1024)
	gs.SampleVecTo(samples, sigma)
	samplesFloat := vec.Cast[float64](samples)
	meanSample, stdDevSample := meanStdDev(samplesFloat)

	k := 3.29 // From the GLITCH test suite
	N := float64(len(samples))
	assert.InDelta(t, mean, meanSample, k*sigma/math.Sqrt(N))
	assert.InDelta(t, sigma, stdDevSample, k*sigma/math.Sqrt(2*(N-1)))
}
