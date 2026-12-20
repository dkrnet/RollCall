# SPDX-License-Identifier: AGPL-3.0-only
# Build with the target distribution's compiler, PAM headers and libpam.
CC ?= cc
CFLAGS ?= -O2
CPPFLAGS ?=
LDFLAGS ?=
.PHONY: all clean
all: build/pam_rollcall.so

build/pam_rollcall.so: pam_rollcall.c pam_notice.c
	mkdir -p build
	$(CC) $(CPPFLAGS) $(CFLAGS) -Wall -Wextra -Werror -fPIC -fstack-protector-strong -shared $(LDFLAGS) -Wl,-z,relro,-z,now,-z,noexecstack,--no-undefined -o $@ $^ -lpam

clean:
	rm -f build/pam_rollcall.so
