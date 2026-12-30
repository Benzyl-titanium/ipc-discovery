# SPDX-License-Identifier: MIT
CC       ?= gcc
CFLAGS   ?= -O2 -Wall -Wextra -std=gnu11
LDFLAGS  ?= -lpthread
STRIP    ?= strip
PREFIX   ?= /usr/local
STATIC   ?= 0

ifeq ($(STATIC),1)
  LDFLAGS += -static
endif

TARGET   := ipc-discovery-web
SRCS     := src/util.c src/netif.c src/protocols.c src/cache.c src/route.c src/probe.c src/l3scan.c src/engine.c src/http.c src/main.c
OBJS     := $(SRCS:.c=.o)
TEST_BIN := test_suite
TEST_SRCS:= tests/test_suite.c src/util.c src/protocols.c src/cache.c src/route.c src/probe.c src/l3scan.c src/netif.c

.PHONY: all assets test test-asan windows clean strip install uninstall

all: $(TARGET)

assets:
	python3 scripts/gen_assets.py

src/static_assets.h: static/index.html static/app.js static/style.css scripts/gen_assets.py
	@if command -v python3 >/dev/null 2>&1; then \
		python3 scripts/gen_assets.py; \
	elif [ ! -f $@ ]; then \
		echo "error: python3 is required to generate $@" >&2; \
		exit 1; \
	fi

windows:
	zig cc -target x86_64-windows-gnu -O2 -Wall -Wextra -Werror -std=gnu11 -s -Isrc \
		$(SRCS) -lws2_32 -liphlpapi -ladvapi32 -lshell32 -o ipc-discovery-web.exe

test: $(TEST_SRCS) src/ipc.h src/compat.h
	$(CC) $(CFLAGS) -Isrc -o $(TEST_BIN) $(TEST_SRCS) $(LDFLAGS)
	./$(TEST_BIN)

test-asan: $(TEST_SRCS) src/ipc.h src/compat.h
	$(CC) -g -O1 -fsanitize=address,undefined -Wall -Wextra -Werror -std=gnu11 -Isrc -o $(TEST_BIN) $(TEST_SRCS) -lpthread
	./$(TEST_BIN)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

src/http.o: src/http.c src/ipc.h src/compat.h src/static_assets.h
	$(CC) $(CFLAGS) -c -o $@ $<

src/%.o: src/%.c src/ipc.h src/compat.h
	$(CC) $(CFLAGS) -c -o $@ $<

strip: $(TARGET)
	$(STRIP) $(TARGET) || true

install: $(TARGET)
	install -d "$(DESTDIR)$(PREFIX)/bin"
	install -d "$(DESTDIR)$(PREFIX)/share/ipc-discovery/static"
	install -m 0755 $(TARGET) "$(DESTDIR)$(PREFIX)/bin/$(TARGET)"
	ln -sf "$(TARGET)" "$(DESTDIR)$(PREFIX)/bin/ipc-discovery"
	install -m 0644 static/* "$(DESTDIR)$(PREFIX)/share/ipc-discovery/static/"

uninstall:
	rm -f "$(DESTDIR)$(PREFIX)/bin/$(TARGET)" "$(DESTDIR)$(PREFIX)/bin/ipc-discovery"
	rm -rf "$(DESTDIR)$(PREFIX)/share/ipc-discovery"

clean:
	rm -f $(TARGET) $(TARGET).exe $(TEST_BIN) $(OBJS) ipc-discovery-web-*
