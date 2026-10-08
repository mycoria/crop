package crop

import (
	"bytes"
	"testing"
)

func TestNewSecret(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct{ length, want int }{
		{-1, minSecretLength},
		{0, minSecretLength},
		{minSecretLength - 1, minSecretLength},
		{minSecretLength, minSecretLength},
		{100, 100},
	} {
		if got := len(NewSecret(tc.length)); got != tc.want {
			t.Fatalf("len(NewSecret(%d)) = %d, want %d", tc.length, got, tc.want)
		}
	}

	if a, b := NewSecret(0), NewSecret(0); bytes.Equal(a, b) || allZero(a) {
		t.Fatalf("NewSecret returned repeated or zero secrets: %x, %x", a, b)
	}
}
