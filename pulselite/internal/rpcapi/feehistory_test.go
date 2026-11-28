package rpcapi

import (
	"context"
	"strings"
	"testing"
)

func percentiles(n int) []float64 {
	p := make([]float64, n)
	for i := range p {
		p[i] = 50
	}
	return p
}

func TestFeeHistoryPercentileLimit(t *testing.T) {
	const limit = 100 // geth's maxQueryLimit
	_, c := setup(t)
	ctx := context.Background()
	var fh feeHistoryResult
	if err := c.CallContext(ctx, &fh, "eth_feeHistory", "0x400", "latest", percentiles(limit)); err != nil {
		t.Fatalf("%d percentiles: %v", limit, err)
	}
	if len(fh.Reward) == 0 {
		t.Fatalf("%d percentiles: got no reward rows", limit)
	}
	if len(fh.Reward[0]) != limit {
		t.Fatalf("%d percentiles: got %d rewards per block", limit, len(fh.Reward[0]))
	}
	err := c.CallContext(ctx, &fh, "eth_feeHistory", "0x400", "latest", percentiles(limit+1))
	if err == nil || !strings.Contains(err.Error(), "over the query limit") {
		t.Fatalf("%d percentiles: want query limit error, got %v", limit+1, err)
	}
}
