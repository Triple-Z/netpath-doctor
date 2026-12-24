// Package bpf embeds the T0 observation programs.
package bpf

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go@v0.22.0 -go-package bpf -output-stem ktrace -type event -target bpfel -cflags "-O2 -g -Wall -Werror -mcpu=v3" Ktrace ktrace.bpf.c
