#!/usr/bin/env bash
# check-archives.sh DIST: the main archive must not contain anything of the
# helper, and the helper must come with its licenses and the eBPF source.
set -euo pipefail
cd "$1"
fail=0
check() { # archive, expected list
	local got
	got=$(tar -tzf "$1" | sort)
	if [ "$got" != "$(printf '%s\n' "${@:2}" | sort)" ]; then
		echo "$1 contains:"; echo "$got"; fail=1
	fi
	grep -q " $1\$" checksums.txt || { echo "$1 is not in checksums.txt"; fail=1; }
}
main=(netpath-doctor_*.tar.gz) helper=(netpath-doctor-ebpf_*.tar.gz)
[ ${#main[@]} = 4 ] && [ ${#helper[@]} = 2 ] || { ls; exit 1; }
for a in "${main[@]}"; do
	check "$a" LICENSE README.md README.zh-CN.md netpath-doctor
	bin=$(mktemp)
	tar -xzOf "$a" netpath-doctor >"$bin"
	if go version -m "$bin" | grep -P '^\tdep\t'; then echo "$a has dependencies"; fail=1; fi
	rm "$bin"
done
for a in "${helper[@]}"; do
	check "$a" LICENSE THIRD_PARTY_NOTICES bpf/LICENSE bpf/ktrace.bpf.c netpath-doctor-ebpf
done
exit $fail
