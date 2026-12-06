CLANG ?= clang
MULTIARCH ?= $(shell $(CC) -print-multiarch)
MELOCORE ?= melocore
SPIN ?= spin
OBJECT = build/nanshon.bpf.o

.PHONY: all generate test
all: generate
	$(SPIN) build

generate: $(OBJECT) generated/abi.rb
	"$(MELOCORE)" gen $(OBJECT)

build/numbers.h generated/abi.rb &: tools/abi.py
	mkdir -p build generated
	CC="$(CC)" python3 tools/abi.py

$(OBJECT): src/nanshon.bpf.c build/numbers.h
	$(CLANG) -O2 -g -fdebug-compilation-dir=. -target bpfel -Ibuild $(if $(MULTIARCH),-I/usr/include/$(MULTIARCH)) -c $< -o $@

test: all
	sudo python3 test/integration.py
	sudo python3 test/process_tree.py
