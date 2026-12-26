package seccomp

import "testing"

func TestFilterBuilderCrossPlatform(t *testing.T) {
	for _, tc := range []struct {
		name    string
		pol     Policy
		wantLen int
	}{
		{"hardened_none", DefaultHardenedPolicy(NetNone), 52},
		{"hardened_gateway", DefaultHardenedPolicy(NetGateway), 52},
		{"hardened_host", DefaultHardenedPolicy(NetHost), 54},
	} {
		insns, err := BuildFilterX86_64(tc.pol)
		if err != nil {
			t.Fatalf("%s: BuildFilterX86_64: %v", tc.name, err)
		}
		if len(insns) != tc.wantLen {
			t.Fatalf("%s: filter len = %d, want %d", tc.name, len(insns), tc.wantLen)
		}
	}

	if m, err := ParseNetworkMode("gateway"); err != nil || m != NetGateway {
		t.Fatalf("ParseNetworkMode(gateway) = (%v, %v)", m, err)
	}
	if _, err := ParseNetworkMode("unknown-mode"); err == nil {
		t.Fatal("expected fail-closed error on unknown network mode")
	}
}
