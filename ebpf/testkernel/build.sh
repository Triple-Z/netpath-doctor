#!/usr/bin/env bash
# build.sh VERSION SHA256 OUTPUT: builds a kernel for the running architecture.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
version=$1 sum=$2 out=$(realpath -m "$3")
work=$(mktemp -d)
cd "$work"
curl -fsSL -o linux.tar.xz "https://cdn.kernel.org/pub/linux/kernel/v${version%%.*}.x/linux-$version.tar.xz"
echo "$sum  linux.tar.xz" | sha256sum -c -
tar -xf linux.tar.xz --strip-components=1
make -s defconfig
scripts/kconfig/merge_config.sh -m .config "$here/config" >/dev/null
make -s olddefconfig
for o in VETH TUN NET_NS NF_TABLES NF_TABLES_IPV4 BPF_SYSCALL BPF_JIT BPF_EVENTS \
	DEBUG_INFO_BTF 9P_FS OVERLAY_FS NET_9P_VIRTIO VIRTIO_NET \
	SECURITYFS DEBUG_FS TRACING NFT_REDIR NFT_NAT IP_MULTIPLE_TABLES \
	NET_CLS_MATCHALL NET_SCH_INGRESS NET_ACT_GACT CGROUP_BPF PID_NS; do
	grep -q "^CONFIG_$o=y" .config || { echo "CONFIG_$o is missing"; missing=1; }
done
[ -z "${missing:-}" ]
case $(uname -m) in
x86_64) target=bzImage image=arch/x86/boot/bzImage ;;
aarch64) target=Image image=arch/arm64/boot/Image ;;
esac
make -s -j"$(nproc)" $target
mkdir -p "$(dirname "$out")"
cp "$image" "$out"
