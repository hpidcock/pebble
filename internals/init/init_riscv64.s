// Copyright (c) 2026 Canonical Ltd
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License version 3 as
// published by the Free Software Foundation.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//go:build linux

#include "textflag.h"

#define AT_FDCWD   -100
#define SYS_openat 56
#define SYS_close  57
#define SYS_read   63

// initCalled is set to 1 by Init and reported by hasInit.
GLOBL initCalled<>(SB), NOPTR, $1

DATA testfilePath<>+0(SB)/8, $"testfile"
DATA testfilePath<>+8(SB)/8, $".txt\x00\x00\x00\x00"
GLOBL testfilePath<>(SB), RODATA|NOPTR, $16

// testfileEnv+10 is the NUL terminator, which doubles as an empty string.
DATA testfileEnv<>+0(SB)/8, $"TESTFILE"
DATA testfileEnv<>+8(SB)/8, $"=1\x00\x00\x00\x00\x00\x00"
GLOBL testfileEnv<>(SB), RODATA|NOPTR, $16

// Init is the program entry point, used in place of _rt0_riscv64_linux by
// linking with -E=github.com/canonical/pebble/internals/init.Init.
//
// It runs before the Go runtime exists: there is no g, no TLS and no Go
// stack, so it may only use raw syscalls and the kernel-provided stack:
//
//	0(SP)                argc
//	8(SP)                argv[0..argc-1]
//	8+8*argc(SP)         NULL
//	16+8*argc(SP)        envp[0..], NULL, auxv...
//
// If testfile.txt is exactly "1", optionally followed by a newline,
// "TESTFILE=1" is prepended to envp. argc, argv and argv's NULL terminator
// slide down two words (keeping the stack 16-byte aligned), which frees two
// slots directly before envp[0]. The first takes the new entry, so it wins
// over any TESTFILE already in the environment; the second takes an empty
// string, which Go ignores.
TEXT ·Init(SB),NOSPLIT|NOFRAME,$0-0
	MOV	$initCalled<>(SB), T0
	MOV	$1, T1
	MOVB	T1, (T0)

	// fd = openat(AT_FDCWD, "testfile.txt", O_RDONLY, 0)
	MOV	$AT_FDCWD, A0
	MOV	$testfilePath<>(SB), A1
	MOV	ZERO, A2
	MOV	ZERO, A3
	MOV	$SYS_openat, A7
	ECALL
	BLTZ	A0, done
	MOV	A0, S2			// fd

	// n = read(fd, buf, 16), with buf a scratch area below the stack.
	ADD	$-16, X2
	MOV	X2, A1
	MOV	$16, A2
	MOV	$SYS_read, A7
	ECALL
	MOV	A0, S3			// n (or -errno)
	MOVBU	0(X2), S4
	MOVBU	1(X2), S5
	ADD	$16, X2

	// close(fd)
	MOV	S2, A0
	MOV	$SYS_close, A7
	ECALL

	MOV	$1, T0
	BEQ	S3, T0, first
	MOV	$2, T0
	BNE	S3, T0, done
	MOV	$'\n', T0
	BNE	S5, T0, done
first:
	MOV	$'1', T0
	BNE	S4, T0, done

	MOV	0(X2), T0
	ADD	$2, T0			// argc + argv[argc] + NULL
	MOV	X2, T1			// src
	ADD	$-16, X2
	MOV	X2, T2			// dst
copy:
	MOV	0(T1), T3
	MOV	T3, 0(T2)
	ADD	$8, T1
	ADD	$8, T2
	ADD	$-1, T0
	BNEZ	T0, copy
	MOV	$testfileEnv<>(SB), T3
	MOV	T3, 0(T2)		// "TESTFILE=1"
	ADD	$10, T3
	MOV	T3, 8(T2)		// ""

done:
	JMP	_rt0_riscv64_linux(SB)

// func hasInit() bool
TEXT ·hasInit(SB),NOSPLIT,$0-1
	MOV	$initCalled<>(SB), T0
	MOVBU	(T0), T1
	MOVB	T1, ret+0(FP)
	RET
