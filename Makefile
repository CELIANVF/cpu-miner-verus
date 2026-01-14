# Simplified CPU-only Verus Miner Makefile
CC = gcc
CXX = g++
CFLAGS = -O3 -Wall -march=native -mtune=native -fno-strict-aliasing
CXXFLAGS = -O3 -Wall -std=c++11 -march=native -mtune=native -fno-strict-aliasing
LDFLAGS = -lpthread -lcurl -lssl -lcrypto -ljansson

# Check for OpenMP support (optional, will use if available)
# Prevent compiler from reading from stdin (which can hang the build if no input)
OPENMP_CFLAGS = $(shell $(CC) -fopenmp -E - < /dev/null >/dev/null 2>&1 && echo "-fopenmp" || echo "")
ifneq ($(OPENMP_CFLAGS),)
    CFLAGS += $(OPENMP_CFLAGS)
    CXXFLAGS += $(OPENMP_CFLAGS)
    LDFLAGS += $(OPENMP_CFLAGS)
    $(info OpenMP support detected and enabled)
else
    $(info OpenMP not available, building without it)
endif
$(info Build flags: CFLAGS=$(CFLAGS))
$(info Build flags: CXXFLAGS=$(CXXFLAGS))

# Source files
# Use native verus_clhash.cpp by default; the portable version is for WASM and causes
# duplicate symbols if both are linked.
VERUS_SRC = verus/haraka.c verus/haraka_portable.c \
            verus/verus_clhash.cpp \
            verus/verusscan_simple.cpp

# Object files
VERUS_OBJ = $(VERUS_SRC:.c=.o)
VERUS_OBJ := $(VERUS_OBJ:.cpp=.o)

# Main source and stratum
MAIN_SRC = cpu-miner.cpp stratum.cpp
MAIN_OBJ = $(MAIN_SRC:.cpp=.o)

# Include directories
INCLUDES = -I. -Iverus

# Target
TARGET = cpu-miner

.PHONY: all clean

all: $(TARGET)

$(TARGET): $(VERUS_OBJ) $(MAIN_OBJ)
	$(CXX) $(CXXFLAGS) -o $@ $^ $(LDFLAGS)

%.o: %.c
	$(CC) $(CFLAGS) $(INCLUDES) -c $< -o $@

%.o: %.cpp
	$(CXX) $(CXXFLAGS) $(INCLUDES) -c $< -o $@

clean:
	rm -f $(TARGET) $(VERUS_OBJ) $(MAIN_OBJ)
