# kernel module Makefile for building eBPF objects
CLANG ?= clang
LLVM_STRIP ?= llvm-strip
BPF_CFLAGS := -O2 -g -target bpf -D__TARGET_ARCH_x86
BPF_CFLAGS += -Iheaders
BPF_CFLAGS += -Wall -Werror -Wno-missing-declarations
BPF_CFLAGS += -mlittle-endian

# Individual source files (each compiles to its own .bpf.o)
SRCS := $(wildcard probes/lsm/*.bpf.c probes/kprobe/*.bpf.c probes/net/*.bpf.c probes/task/*.bpf.c)
OBJS := $(SRCS:.bpf.c=.bpf.o)

.PHONY: all clean list

all: $(OBJS)

# Individual compilation rule
%.bpf.o: %.bpf.c
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@
	$(LLVM_STRIP) -g $@

clean:
	rm -f probes/*/*.bpf.o probes/*/*.ll

# Print all targets for debugging
list:
	@echo "Individual objects:"
	@for o in $(OBJS); do echo "  $$o"; done
