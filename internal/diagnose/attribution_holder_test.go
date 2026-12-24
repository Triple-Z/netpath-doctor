package diagnose

import (
	"strings"
	"testing"

	"github.com/Triple-Z/netpath-doctor/internal/i18n"
	"github.com/Triple-Z/netpath-doctor/internal/model"
)

func hasCJK(s string) bool {
	for _, r := range s {
		if r >= 0x4e00 && r <= 0x9fff {
			return true
		}
	}
	return false
}

// The kernel itself names the interface in /proc/<pid>/fdinfo, so ownership is
// a fact and must never be downgraded to a heuristic.
func TestAttributeInterfaceWithHolderIsKernelEvidence(t *testing.T) {
	tun := &model.Interface{Name: "tun0", Kind: "tun"}
	agents := []model.Agent{{PID: 1004, Kind: "mihomo", Name: "Clash Verge (mihomo core)"}}
	holder := &TUNHolder{PID: 4242, Comm: "sing-box", Source: "/proc/4242/fdinfo/7"}

	got := AttributeInterfaceWithHolder(i18n.LangEN, tun, nil, agents, nil, holder)
	if got.Confidence != "high" {
		t.Errorf("Confidence = %q, want high", got.Confidence)
	}
	if got.Evidence != EvidenceProcFDInfo {
		t.Errorf("Evidence = %q, want %q", got.Evidence, EvidenceProcFDInfo)
	}
	if got.PID != 4242 {
		t.Errorf("PID = %d, want the holder pid 4242", got.PID)
	}
	if got.Owner != "sing-box" {
		t.Errorf("Owner = %q, want the comm of the holder", got.Owner)
	}
	if got.Kind != "tun" {
		t.Errorf("Kind = %q, want the interface kind", got.Kind)
	}
	if !strings.Contains(got.Basis, "/proc/4242/fdinfo/7") {
		t.Errorf("Basis = %q, want it to name the source file", got.Basis)
	}
	if !strings.Contains(got.Basis, "tun0") {
		t.Errorf("Basis = %q, want it to name the interface", got.Basis)
	}

	zh := AttributeInterfaceWithHolder(i18n.LangZH, tun, nil, agents, nil, holder)
	if zh.Evidence != EvidenceProcFDInfo || zh.Confidence != "high" {
		t.Errorf("zh attribution = %+v", zh)
	}
	if hasCJK(got.Basis) {
		t.Errorf("the English basis must not contain CJK: %q", got.Basis)
	}
	if !hasCJK(zh.Basis) {
		t.Errorf("the Chinese basis must be localised: %q", zh.Basis)
	}
}

// A holder that is also a recognised daemon keeps the product name, so the
// attribution stays consistent with the process list.
func TestAttributeInterfaceWithHolderPrefersTheKnownAgent(t *testing.T) {
	tun := &model.Interface{Name: "tun0", Kind: "tun"}
	agents := []model.Agent{{PID: 4242, Kind: "mihomo", Name: "Clash Verge (mihomo core)"}}
	holder := &TUNHolder{PID: 4242, Comm: "verge-mihomo", Source: "/proc/4242/fdinfo/7"}

	got := AttributeInterfaceWithHolder(i18n.LangEN, tun, nil, agents, nil, holder)
	if got.Owner != "Clash Verge (mihomo core)" || got.Kind != "mihomo" {
		t.Fatalf("attribution = %+v, want the recognised daemon", got)
	}
	if got.Confidence != "high" || got.Evidence != EvidenceProcFDInfo {
		t.Fatalf("attribution = %+v, want high / %s", got, EvidenceProcFDInfo)
	}
}

// Reading the evidence can fail for a dozen reasons; every one of them must
// leave the result exactly as it was before.
func TestAttributeInterfaceWithoutHolderIsTheHeuristic(t *testing.T) {
	agents := []model.Agent{
		{PID: 302, Kind: "clash", Name: "Clash Verge service", Args: "clash-verge-service"},
		{PID: 1004, Kind: "mihomo", Name: "Clash Verge (mihomo core)", Args: "verge-mihomo -d x -f y"},
	}
	cases := []struct {
		name  string
		iface *model.Interface
		route *model.Route
	}{
		{"nil interface", nil, nil},
		{"loopback", &model.Interface{Name: "lo", Kind: "loopback"}, nil},
		{"physical", &model.Interface{Name: "eth0", Kind: "physical"}, nil},
		{"fakeip tun", &model.Interface{Name: "utun1024", Kind: "tun-fakeip", IPv4: []string{"198.18.0.1/30"}}, &model.Route{Gateway: "198.18.0.1"}},
		{"plain tun", &model.Interface{Name: "tun0", Kind: "tun"}, nil},
		{"unknown kind", &model.Interface{Name: "zt0", Kind: "zerotier"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := AttributeInterface(i18n.LangEN, tc.iface, tc.route, agents, nil)
			got := AttributeInterfaceWithHolder(i18n.LangEN, tc.iface, tc.route, agents, nil, nil)
			if got != want {
				t.Fatalf("no evidence must not change anything:\n got %+v\nwant %+v", got, want)
			}
			if got.Evidence != EvidenceHeuristic {
				t.Fatalf("Evidence = %q, want %q", got.Evidence, EvidenceHeuristic)
			}
		})
	}
}

// A process cannot hold a physical NIC or the loopback device through
// /dev/net/tun, so the evidence must never override those two verdicts.
func TestAttributeInterfaceHolderNeverOverridesPhysicalOrLoopback(t *testing.T) {
	holder := &TUNHolder{PID: 4242, Comm: "sing-box", Source: "/proc/4242/fdinfo/7"}
	for _, tc := range []struct {
		name  string
		iface *model.Interface
		kind  string
	}{
		{"physical", &model.Interface{Name: "eth0", Kind: "physical"}, "physical"},
		{"loopback", &model.Interface{Name: "lo", Kind: "loopback"}, "loopback"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := AttributeInterfaceWithHolder(i18n.LangEN, tc.iface, nil, nil, nil, holder)
			if got.Kind != tc.kind || got.Evidence != EvidenceHeuristic {
				t.Fatalf("attribution = %+v, want kind %q and heuristic evidence", got, tc.kind)
			}
		})
	}
}
