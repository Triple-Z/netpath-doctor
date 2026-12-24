package cli

import (
	"context"
	"testing"

	"github.com/Triple-Z/netpath-doctor/internal/model"
	"github.com/Triple-Z/netpath-doctor/internal/platform"
)

// tunHolderFakeCollector adds the TUNHolders method the Linux collector
// exposes, so the wiring can be exercised without a real /proc.
type tunHolderFakeCollector struct {
	baseCollector
	holders []platform.TUNHolder
	asked   string
}

func (c *tunHolderFakeCollector) TUNHolders(_ context.Context, iface string) []platform.TUNHolder {
	c.asked = iface
	return c.holders
}

func TestPickTUNHolder(t *testing.T) {
	iface := &model.Interface{Name: "tun0", Kind: "tun"}

	t.Run("no evidence is not an error", func(t *testing.T) {
		col := &tunHolderFakeCollector{}
		if got := pickTUNHolder(context.Background(), col, nil, iface); got != nil {
			t.Fatalf("got %+v, want nil", got)
		}
		if col.asked != "tun0" {
			t.Fatalf("the collector was asked about %q", col.asked)
		}
	})

	t.Run("single holder", func(t *testing.T) {
		col := &tunHolderFakeCollector{holders: []platform.TUNHolder{
			{PID: 4242, Comm: "sing-box", Source: "/proc/4242/fdinfo/7"},
		}}
		got := pickTUNHolder(context.Background(), col, nil, iface)
		if got == nil || got.PID != 4242 || got.Comm != "sing-box" || got.Source != "/proc/4242/fdinfo/7" {
			t.Fatalf("got %+v", got)
		}
	})

	t.Run("prefers a recognised agent", func(t *testing.T) {
		col := &tunHolderFakeCollector{holders: []platform.TUNHolder{
			{PID: 100, Comm: "helper", Source: "/proc/100/fdinfo/3"},
			{PID: 200, Comm: "verge-mihomo", Source: "/proc/200/fdinfo/4"},
		}}
		agents := []model.Agent{{PID: 200, Kind: "mihomo", Name: "Clash Verge (mihomo core)"}}
		got := pickTUNHolder(context.Background(), col, agents, iface)
		if got == nil || got.PID != 200 {
			t.Fatalf("got %+v, want the agent pid 200", got)
		}
	})

	t.Run("collector without the method", func(t *testing.T) {
		if got := pickTUNHolder(context.Background(), &baseCollector{}, nil, iface); got != nil {
			t.Fatalf("got %+v, want nil", got)
		}
	})

	t.Run("no interface", func(t *testing.T) {
		col := &tunHolderFakeCollector{holders: []platform.TUNHolder{{PID: 1}}}
		if got := pickTUNHolder(context.Background(), col, nil, nil); got != nil {
			t.Fatalf("got %+v, want nil", got)
		}
		if got := pickTUNHolder(context.Background(), col, nil, &model.Interface{Name: ""}); got != nil {
			t.Fatalf("got %+v, want nil", got)
		}
	})
}
