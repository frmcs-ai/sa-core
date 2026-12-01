package upf

import (
	"testing"

	"github.com/makemytechnology/mmt-studio-core/nf/upf/internal/logger"
)

func TestLoadAPNPoolsRequiresCompleteExplicitConfiguration(t *testing.T) {
	log := logger.Get("net-setup-test")
	for _, value := range []string{
		"",
		"internet",
		"Bad:10.250.0.0/24",
		"internet:10.250.0.1/24",
		"internet:10.250.0.0/24,ims:10.250.0.0/25",
		"internet:10.250.0.0/24,ims:10.250.0.0/24",
		"internet:10.250.0.0/24,",
	} {
		t.Run(value, func(t *testing.T) {
			t.Setenv("UPF_APN_POOLS", value)
			if got := loadAPNPools(log); got != nil {
				t.Fatalf("loadAPNPools(%q) = %#v, want fail-closed nil", value, got)
			}
		})
	}
}

func TestLoadAPNPoolsPreservesExplicitDNNPoolMapping(t *testing.T) {
	t.Setenv("UPF_APN_POOLS", "performance.example:10.250.0.0/25,performance.example:10.250.0.128/25")
	got := loadAPNPools(logger.Get("net-setup-test"))
	if len(got) != 1 || got[0].APNName != "performance.example" || len(got[0].IPPools) != 2 ||
		got[0].IPPools[0] != "10.250.0.0/25" || got[0].IPPools[1] != "10.250.0.128/25" {
		t.Fatalf("unexpected explicit pool mapping: %#v", got)
	}
}

func TestValidDNN(t *testing.T) {
	for _, value := range []string{"internet", "performance.example", "a-1.example"} {
		if !ValidDNN(value) {
			t.Fatalf("ValidDNN(%q) = false", value)
		}
	}
	for _, value := range []string{"", "Bad", "-bad", "bad-", "bad..example"} {
		if ValidDNN(value) {
			t.Fatalf("ValidDNN(%q) = true", value)
		}
	}
}
