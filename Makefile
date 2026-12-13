# The PC build and tests. The AuroraOS app is built with the SDK's aurcc.py:
# see README.md.
CC ?= cc
CFLAGS ?= -O2 -g -Wall -Wextra -std=c99 -D_DEFAULT_SOURCE -D_DARWIN_C_SOURCE
CPPFLAGS += -Isrc -Ithird_party/monocypher
CORE = src/buf.c src/sha256.c src/util.c src/ssh.c src/vfs.c src/sftp.c src/shell.c src/uitext.c \
       third_party/monocypher/monocypher.c third_party/monocypher/monocypher-ed25519.c

all: build/aurora-sshd-host build/test-core

build/aurora-sshd-host: $(CORE) host/main.c src/*.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ $(CORE) host/main.c

build/test-core: $(CORE) tests/test_core.c src/*.h
	@mkdir -p build
	$(CC) $(CFLAGS) $(CPPFLAGS) -o $@ $(CORE) tests/test_core.c

# The AuroraOS app; needs devkitARM and an AuroraOS checkout (AURORA=path).
AURORA ?= ../AuroraOS
app:
	@mkdir -p build
	python3 $(AURORA)/sdk/aurcc.py build app src third_party/monocypher \
	  -I src -I third_party/monocypher -I $(AURORA)/include \
	  -D crypto_wipe=assh_crypto_wipe \
	  -o build/AuroraSSH.bin
	python3 tools/mkicon.py embed build/AuroraSSH.bin

test: all
	./build/test-core
	./tests/test_openssh.sh

clean:
	rm -rf build

.PHONY: all app test clean
