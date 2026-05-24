.PHONY: all build generate clean run check-deps diag

CLANG ?= clang-14
ifeq ($(shell which $(CLANG) 2>/dev/null),)
CLANG := clang
endif

all: build

check-deps:
	@echo "Checking dependencies..."
	@which $(CLANG) >/dev/null || (echo "ERROR: clang not found. Install: sudo apt-get install clang-14 llvm-14" && exit 1)
	@which go >/dev/null || (echo "ERROR: go not found" && exit 1)
	@test -f /sys/kernel/btf/vmlinux || (echo "WARNING: BTF not found at /sys/kernel/btf/vmlinux" && echo "  Install: sudo apt-get install linux-tools-$$(uname -r) linux-cloud-tools-$$(uname -r)")
	@echo "All required dependencies found"

generate: check-deps
	go generate ./...

build: generate
	go build -v -o ebpf-monitor .

clean:
	rm -f ebpf-monitor
	rm -f bpf_bpf*.go
	rm -f bpf_bpf*.o
	rm -rf /sys/fs/bpf/ebpf-monitor

run: build
	sudo -E ./ebpf-monitor

diag:
	sudo cat /sys/kernel/security/lsm 2>/dev/null || true
	sudo cat /proc/sys/kernel/unprivileged_bpf_disabled 2>/dev/null || true
	ls -la /sys/fs/bpf/ 2>/dev/null || true
	@echo "Kernel version: $$(uname -r)"
	@echo "Config BTF:" && zcat /proc/config.gz 2>/dev/null | grep BTF || true

docker-up:
	docker-compose up -d

docker-down:
	docker-compose down
