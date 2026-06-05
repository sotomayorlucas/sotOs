BSSL := ../../../external/bearssl
CFLAGS := -I../../../include -I../../net-phantom -I$(BSSL)/inc -I$(BSSL)/src -O2 -Wall
LIB := $(BSSL)/build/libbearssl.a
SRC := ../../net-phantom/tls13_wire.c ../../net-phantom/tls13_keysched.c
TESTS := test_wire test_keysched test_schedule
all: $(TESTS)
	@for t in $(TESTS); do echo "== $$t =="; ./$$t || exit 1; done
test_wire: test_wire.c $(SRC)
	$(CC) $(CFLAGS) -o $@ $^ $(LIB)
test_keysched: test_keysched.c $(SRC)
	$(CC) $(CFLAGS) -o $@ $^ $(LIB)
test_schedule: test_schedule.c $(SRC)
	$(CC) $(CFLAGS) -o $@ $^ $(LIB)
clean:
	rm -f $(TESTS)
