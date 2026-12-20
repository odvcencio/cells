package eusociacell

import (
	"testing"

	"github.com/odvcencio/cells"
	eusocia "github.com/odvcencio/eusocia"
)

func TestBridge_SPIv010Parity(t *testing.T) {
	var _ eusocia.CellBrancher = (*instanceAdapter)(nil)

	caps := toEusCaps(cells.Capabilities{
		Backend:           "linux-kvm",
		TrustBoundary:     cells.TrustHardwareVM,
		MultiTenantSafe:   true,
		Hypervisor:        "firecracker",
		UnavailableReason: "none",
	})
	if caps.TrustBoundary != cells.TrustHardwareVM || !caps.MultiTenantSafe || caps.Hypervisor != "firecracker" || caps.UnavailableReason != "none" {
		t.Fatalf("capability fields lost: %+v", caps)
	}

	in := eusocia.CellSpec{
		Network: eusocia.CellNetworkPolicy{
			Mode:          "gateway",
			Allowlist:     []string{"api.example.com"},
			GatewaySocket: "/run/gw.sock",
		},
		Artifacts: []eusocia.CellArtifactMount{
			{Name: "weights", Source: "/data/w", Target: "/mnt/w", ReadOnly: true},
		},
	}
	round := toEusociaSpec(toCellsSpec(in))
	if round.Network.GatewaySocket != "/run/gw.sock" || len(round.Artifacts) != 1 || round.Artifacts[0].Name != "weights" {
		t.Fatalf("spec round-trip lost fields: %+v", round)
	}
}
