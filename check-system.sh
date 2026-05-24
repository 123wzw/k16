#!/bin/bash

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo "========================================"
echo "  eBPF System Compatibility Checker"
echo "========================================"
echo ""

PASS=0
WARN=0
FAIL=0

check() {
    if eval "$2"; then
        echo -e "${GREEN}[PASS]${NC} $1"
        PASS=$((PASS+1))
    else
        echo -e "${RED}[FAIL]${NC} $1"
        FAIL=$((FAIL+1))
    fi
}

warn() {
    if eval "$2"; then
        echo -e "${GREEN}[PASS]${NC} $1"
        PASS=$((PASS+1))
    else
        echo -e "${YELLOW}[WARN]${NC} $1"
        WARN=$((WARN+1))
    fi
}

echo "=== System Information ==="
echo "OS: $(uname -s)"
echo "Kernel: $(uname -r)"
echo "Arch: $(uname -m)"
echo ""

echo "=== Kernel Version Check ==="
KERNEL_VERSION=$(uname -r | cut -d'-' -f1)
KERNEL_MAJOR=$(echo $KERNEL_VERSION | cut -d'.' -f1)
KERNEL_MINOR=$(echo $KERNEL_VERSION | cut -d'.' -f2)
check "Kernel >= 5.8" "[ $KERNEL_MAJOR -ge 5 ] && ( [ $KERNEL_MAJOR -gt 5 ] || [ $KERNEL_MINOR -ge 8 ] )"

echo ""
echo "=== Required Kernel Configs ==="
if [ -f /proc/config.gz ]; then
    check "CONFIG_BPF=y" "zcat /proc/config.gz | grep -q 'CONFIG_BPF=y'"
    check "CONFIG_BPF_SYSCALL=y" "zcat /proc/config.gz | grep -q 'CONFIG_BPF_SYSCALL=y'"
    check "CONFIG_BPF_JIT=y" "zcat /proc/config.gz | grep -q 'CONFIG_BPF_JIT=y'"
    check "CONFIG_HAVE_EBPF_JIT=y" "zcat /proc/config.gz | grep -q 'CONFIG_HAVE_EBPF_JIT=y'"
    warn "CONFIG_DEBUG_INFO_BTF=y" "zcat /proc/config.gz | grep -q 'CONFIG_DEBUG_INFO_BTF=y'"
    warn "CONFIG_DEBUG_INFO_BTF_MODULES=y" "zcat /proc/config.gz | grep -q 'CONFIG_DEBUG_INFO_BTF_MODULES=y'"
elif [ -f /boot/config-$(uname -r) ]; then
    check "CONFIG_BPF=y" "grep -q 'CONFIG_BPF=y' /boot/config-$(uname -r)"
    check "CONFIG_BPF_SYSCALL=y" "grep -q 'CONFIG_BPF_SYSCALL=y' /boot/config-$(uname -r)"
    check "CONFIG_BPF_JIT=y" "grep -q 'CONFIG_BPF_JIT=y' /boot/config-$(uname -r)"
    check "CONFIG_HAVE_EBPF_JIT=y" "grep -q 'CONFIG_HAVE_EBPF_JIT=y' /boot/config-$(uname -r)"
    warn "CONFIG_DEBUG_INFO_BTF=y" "grep -q 'CONFIG_DEBUG_INFO_BTF=y' /boot/config-$(uname -r)"
    warn "CONFIG_DEBUG_INFO_BTF_MODULES=y" "grep -q 'CONFIG_DEBUG_INFO_BTF_MODULES=y' /boot/config-$(uname -r)"
else
    echo -e "${YELLOW}[WARN]${NC} Cannot check kernel configs (/proc/config.gz not available)"
    WARN=$((WARN+6))
fi

echo ""
echo "=== BTF Availability ==="
warn "BTF exists at /sys/kernel/btf/vmlinux" "test -f /sys/kernel/btf/vmlinux"
warn "BTF exists at /boot/vmlinux-$(uname -r)" "test -f /boot/vmlinux-$(uname -r)"

echo ""
echo "=== BPF Filesystem ==="
check "BPF filesystem mounted" "mount | grep -q 'bpf on /sys/fs/bpf'"
warn "Can write to /sys/fs/bpf" "sudo touch /sys/fs/bpf/test 2>/dev/null && sudo rm /sys/fs/bpf/test 2>/dev/null"

echo ""
echo "=== Tracepoints ==="
check "sys_enter_openat tracepoint available" "test -d /sys/kernel/debug/tracing/events/syscalls/sys_enter_openat"
check "sys_enter_connect tracepoint available" "test -d /sys/kernel/debug/tracing/events/syscalls/sys_enter_connect"

echo ""
echo "=== Required Tools ==="
check "clang is installed" "which clang >/dev/null 2>&1 || which clang-14 >/dev/null 2>&1"
check "llvm is installed" "which llc >/dev/null 2>&1 || which llc-14 >/dev/null 2>&1"
check "Go is installed" "which go >/dev/null 2>&1"
check "bpftool is installed" "which bpftool >/dev/null 2>&1"

echo ""
echo "=== Capabilities ==="
check "Running as root" "[ $(id -u) -eq 0 ]"
if command -v capsh &> /dev/null; then
    warn "CAP_BPF available" "capsh --print | grep -q 'cap_bpf'"
    warn "CAP_PERFMON available" "capsh --print | grep -q 'cap_perfmon'"
fi

echo ""
echo "========================================"
echo "  Summary: ${GREEN}$PASS PASS${NC}, ${YELLOW}$WARN WARN${NC}, ${RED}$FAIL FAIL${NC}"
echo "========================================"

if [ $FAIL -gt 0 ]; then
    echo ""
    echo "Troubleshooting tips:"
    echo "1. Run with sudo: sudo ./check-system.sh"
    echo "2. For missing BTF: sudo apt-get install linux-tools-\$(uname -r) linux-cloud-tools-\$(uname -r)"
    echo "3. For missing clang: sudo apt-get install clang-14 llvm-14"
    echo "4. Mount BPF fs: sudo mount -t bpf bpf /sys/fs/bpf"
fi
