module github.com/Triple-Z/netpath-doctor/ebpf

go 1.25.0

toolchain go1.25.14

require (
	github.com/Triple-Z/netpath-doctor v0.0.0
	github.com/cilium/ebpf v0.22.0
	golang.org/x/sys v0.43.0
)

// The helper always ships together with the netpath-doctor of the same commit.
replace github.com/Triple-Z/netpath-doctor => ../
