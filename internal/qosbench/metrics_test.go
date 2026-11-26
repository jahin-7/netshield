package qosbench

import (
	"math"
	"testing"
)

func near(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

func TestJain(t *testing.T) {
	if got := Jain([]float64{5, 5, 5}); !near(got, 1) {
		t.Errorf("equal shares = %v, want 1", got)
	}
	if got := Jain([]float64{9, 0, 0}); !near(got, 1.0/3) {
		t.Errorf("one hog = %v, want 1/3", got)
	}
	if got := Jain([]float64{4, 1}); !near(got, 25.0/34) {
		t.Errorf("4:1 = %v", got)
	}
	if Jain(nil) != 0 || Jain([]float64{0, 0}) != 0 {
		t.Error("degenerate inputs must give 0")
	}
}

func TestPercentile(t *testing.T) {
	xs := []float64{1, 2, 3, 4, 5}
	for _, tc := range []struct{ p, want float64 }{{0, 1}, {50, 3}, {100, 5}, {25, 2}, {90, 4.6}} {
		if got := Percentile(xs, tc.p); !near(got, tc.want) {
			t.Errorf("p%v = %v, want %v", tc.p, got, tc.want)
		}
	}
	if !math.IsNaN(Percentile(nil, 50)) {
		t.Error("empty input must be NaN")
	}
	in := []float64{5, 1, 3}
	Percentile(in, 50)
	if in[0] != 5 {
		t.Error("input was reordered")
	}
}

func TestMeanStdDev(t *testing.T) {
	if !near(Mean([]float64{1, 2, 3}), 2) || !near(StdDev([]float64{1, 2, 3}), 1) {
		t.Error("mean or stddev wrong")
	}
	if Mean(nil) != 0 || StdDev([]float64{4}) != 0 {
		t.Error("degenerate inputs must give 0")
	}
}

func TestStarvation(t *testing.T) {
	total, longest := Starvation([]float64{5, 0.1, 0.2, 0.1, 5, 0.1, 5}, 1)
	if total != 4 || longest != 3 {
		t.Errorf("got total=%d longest=%d, want 4 and 3", total, longest)
	}
}
