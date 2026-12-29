obj-m += l2tun.o
ccflags-y += -std=gnu17 -Wall -Wextra -Werror -pedantic -pedantic-errors -O3
# Preincluded Linux headers use named variadic macros (not ISO C).
ccflags-y += -Wno-variadic-macros
ccflags-y += -isystem $(srctree)/include -isystem $(srctree)/arch/$(ARCH)/include \
	-isystem $(srctree)/arch/$(ARCH)/include/generated \
	-isystem $(srctree)/include/uapi -isystem $(srctree)/arch/$(ARCH)/include/uapi \
	-isystem $(srctree)/arch/$(ARCH)/include/generated/uapi \
	-isystem $(srctree)/include/generated/uapi
