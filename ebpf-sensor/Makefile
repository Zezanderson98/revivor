CLANG ?= clang
BPF_TARGET := -target bpf -D__TARGET_ARCH_x86 -O2 -g
OUT := revivor.bpf.o
VMLINUX := vmlinux.h

.PHONY: all clean

all: $(OUT)

$(OUT): revivor.bpf.c $(VMLINUX)
	$(CLANG) $(BPF_TARGET) -I. -I/usr/include -c revivor.bpf.c -o $(OUT)

$(VMLINUX):
	@echo "Missing vmlinux.h. Generate it with:"
	@echo "  bpftool btf dump file /sys/kernel/btf/vmlinux format c > ebpf-sensor/vmlinux.h"
	@echo "  (use the header for the running Linux or WSL2 kernel)"
	@false

clean:
	rm -f $(OUT)
