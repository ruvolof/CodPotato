# CodPotato — build with mingw-w64 (Linux cross-compile)
#
#   make            build codpotato.exe
#   make clean      remove the built binary
#
# Requires: x86_64-w64-mingw32-gcc (Debian/Ubuntu: apt-get install mingw-w64)

# make predefines CC=cc, so only replace it if the caller did not set one
export CC
ifeq ($(origin CC),default)
CC := x86_64-w64-mingw32-gcc
endif
CFLAGS  ?= -O2
LDFLAGS ?= -static
LIBS    ?= -lole32 -ladvapi32 -lrpcrt4

TARGET  := codpotato.exe
SRC     := codpotato.c

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(SRC)
	$(CC) $(CFLAGS) -o $@ $< $(LIBS) $(LDFLAGS)

clean:
	rm -f $(TARGET)
