CC = gcc
CFLAGS = -std=c11 -O2 -Wall -Wextra -Wpedantic -Wno-unused-function -Werror -fPIE -fstack-protector-all -fno-omit-frame-pointer -fcf-protection=none -D_FORTIFY_SOURCE=2
LDFLAGS = -pie -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--build-id=sha1

.PHONY: all clean
all: bin/challenge

bin/challenge: src/challenge.c src/common.h
	mkdir -p bin
	$(CC) $(CFLAGS) src/challenge.c -o $@ $(LDFLAGS)
	strip --strip-all $@

clean:
	rm -f bin/challenge
