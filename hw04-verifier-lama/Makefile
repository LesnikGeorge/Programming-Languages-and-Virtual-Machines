RUNTIME = $(HOME)/Documents/YP_VM/Lama/runtime/runtime.a

verifier: vm.c verifier.c byterun.c byterun.h
	gcc -O2 -Wall -Wextra -no-pie -fno-pie vm.c verifier.c byterun.c $(RUNTIME) -o verifier

clean:
	rm -f verifier *.bc