# lowlevel C++ build. Accuracy + speed: -O2 (no CPU-specific flags: the CI
# builds this binary and publishes it as a release, so it must run on any
# x86_64).
CXX := g++
CXXFLAGS := -O2 -std=c++17 -Wall -Wextra -Wno-unused-parameter

SRCS := main.cpp proc.cpp maps.cpp elfsym.cpp pe.cpp output.cpp syscall_io.cpp parse_asm.cpp
OBJS := $(SRCS:.cpp=.o)
BIN := lowlevel-cpp

all: $(BIN)

$(BIN): $(OBJS)
	$(CXX) $(CXXFLAGS) -o $@ $(OBJS)

%.o: %.cpp ll.hpp
	$(CXX) $(CXXFLAGS) -c -o $@ $<

clean:
	rm -f $(OBJS) $(BIN)

.PHONY: all clean
