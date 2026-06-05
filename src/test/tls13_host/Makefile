BSSL := ../../../external/bearssl
CFLAGS := -I../../../include -I../../net-phantom -I$(BSSL)/inc -I$(BSSL)/src -O2 -Wall
LIB := $(BSSL)/build/libbearssl.a
SRC := ../../net-phantom/tls13_wire.c
TESTS := test_wire
all: $(TESTS)
	@for t in $(TESTS); do echo "== $$t =="; ./$$t || exit 1; done
test_wire: test_wire.c $(SRC)
	$(CC) $(CFLAGS) -o $@ $^ $(LIB)
clean:
	rm -f $(TESTS)
