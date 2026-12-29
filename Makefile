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
SRCS     := src/util.c src/netif.c src/protocols.c src/cache.c src/l3scan.c src/engine.c src/http.c src/main.c
OBJS     := $(SRCS:.c=.o)

.PHONY: all assets clean strip install uninstall

all: $(TARGET)

assets:
	python3 scripts/gen_assets.py

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

src/http.o: src/http.c src/ipc.h src/static_assets.h
	$(CC) $(CFLAGS) -c -o $@ $<

src/%.o: src/%.c src/ipc.h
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
	rm -f $(TARGET) $(OBJS) ipc-discovery-web-*
