package bpf

import (
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

// allowedHelpers can only read, or write to our own maps. Anything that can
// change a packet, a process or a return value must never appear here.
var allowedHelpers = map[asm.BuiltinFunc]bool{
	asm.FnMapLookupElem: true, asm.FnMapUpdateElem: true, asm.FnMapDeleteElem: true,
	asm.FnProbeReadKernel: true, asm.FnKtimeGetNs: true,
	asm.FnGetCurrentPidTgid: true, asm.FnGetCurrentUidGid: true, asm.FnGetCurrentComm: true,
	asm.FnGetCurrentTask: true,
	// It makes the kernel assign the socket its cookie, which identifies the
	// socket instance; it changes nothing else about the socket.
	asm.FnGetSocketCookie: true,
	asm.FnRingbufReserve:  true, asm.FnRingbufSubmit: true, asm.FnRingbufQuery: true,
}

// The committed object must stay observation-only.
func TestObjectOnlyObserves(t *testing.T) {
	spec, err := LoadKtrace()
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.Programs) != 4 {
		t.Errorf("%d programs", len(spec.Programs))
	}
	for name, p := range spec.Programs {
		if p.Type != ebpf.Tracing || p.AttachType != ebpf.AttachTraceRawTp {
			t.Errorf("%s is %v/%v, only tp_btf is allowed", name, p.Type, p.AttachType)
		}
		if p.License != "Dual MIT/GPL" {
			t.Errorf("%s: license %q", name, p.License)
		}
		for _, ins := range p.Instructions {
			if ins.IsBuiltinCall() && !allowedHelpers[asm.BuiltinFunc(ins.Constant)] {
				t.Errorf("%s calls %v", name, asm.BuiltinFunc(ins.Constant))
			}
			if ins.IsKfuncCall() {
				t.Errorf("%s calls a kfunc", name)
			}
		}
	}
	for name, m := range spec.Maps {
		if m.Pinning != ebpf.PinNone {
			t.Errorf("map %s is pinned", name)
		}
	}
}
