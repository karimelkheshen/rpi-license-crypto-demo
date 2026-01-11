CXX = g++
CXXFLAGS = -Wall -I../include -std=c++17
LDFLAGS = -lssl -lcrypto

SRC = demo.cpp ../src/crypto_toolkit.cpp
EXEC = ../bin/demo

all: $(EXEC)

$(EXEC): $(SRC)
	@mkdir -p ../bin
	$(CXX) $(CXXFLAGS) $(SRC) -o $(EXEC) $(LDFLAGS)

clean:
	rm -f $(EXEC)

.PHONY: all clean