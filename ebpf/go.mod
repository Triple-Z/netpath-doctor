module github.com/Triple-Z/netpath-doctor/ebpf

go 1.25.0

toolchain go1.25.14

require (
	github.com/Triple-Z/netpath-doctor v0.0.0
	github.com/cilium/ebpf v0.22.0
	github.com/google/nftables v0.3.0
	github.com/vishvananda/netlink v1.3.1
	github.com/vishvananda/netns v0.0.5
	golang.org/x/sys v0.43.0
)

require (
	github.com/google/go-cmp v0.7.0 // indirect
	github.com/mdlayher/netlink v1.7.3-0.20250113171957-fbb4dce95f42 // indirect
	github.com/mdlayher/socket v0.5.1 // indirect
	golang.org/x/net v0.48.0 // indirect
	golang.org/x/sync v0.20.0 // indirect
)

// The helper always ships together with the netpath-doctor of the same commit.
replace github.com/Triple-Z/netpath-doctor => ../
