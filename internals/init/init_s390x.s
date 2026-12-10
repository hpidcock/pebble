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

#define SYS_read  3
#define SYS_open  5
#define SYS_close 6

// initCalled is set to 1 by Init and reported by hasInit.
GLOBL initCalled<>(SB), NOPTR, $1

DATA testfilePath<>+0(SB)/8, $"testfile"
DATA testfilePath<>+8(SB)/8, $".txt\x00\x00\x00\x00"
GLOBL testfilePath<>(SB), RODATA|NOPTR, $16

// testfileEnv+10 is the NUL terminator, which doubles as an empty string.
DATA testfileEnv<>+0(SB)/8, $"TESTFILE"
DATA testfileEnv<>+8(SB)/8, $"=1\x00\x00\x00\x00\x00\x00"
GLOBL testfileEnv<>(SB), RODATA|NOPTR, $16

// Init is the program entry point, used in place of _rt0_s390x_linux by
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
	MOVD	$initCalled<>(SB), R4
	MOVD	$1, R5
	MOVB	R5, 0(R4)

	// fd = open("testfile.txt", O_RDONLY, 0)
	MOVD	$testfilePath<>(SB), R2
	MOVD	$0, R3
	MOVD	$0, R4
	MOVD	$SYS_open, R1
	SYSCALL
	CMPBLT	R2, $0, done
	MOVD	R2, R6			// fd

	// n = read(fd, buf, 16), with buf a scratch area below the stack.
	SUB	$16, R15
	MOVD	R15, R3
	MOVD	$16, R4
	MOVD	$SYS_read, R1
	SYSCALL
	MOVD	R2, R7			// n (or -errno)
	MOVBZ	0(R15), R8
	MOVBZ	1(R15), R9
	ADD	$16, R15

	// close(fd)
	MOVD	R6, R2
	MOVD	$SYS_close, R1
	SYSCALL

	CMPBEQ	R7, $1, first
	CMPBNE	R7, $2, done
	CMPBNE	R9, $'\n', done
first:
	CMPBNE	R8, $'1', done

	MOVD	0(R15), R4
	ADD	$2, R4			// argc + argv[argc] + NULL
	MOVD	R15, R5			// src
	SUB	$16, R15
	MOVD	R15, R6			// dst
copy:
	MOVD	0(R5), R7
	MOVD	R7, 0(R6)
	ADD	$8, R5
	ADD	$8, R6
	SUB	$1, R4
	CMPBNE	R4, $0, copy
	MOVD	$testfileEnv<>(SB), R7
	MOVD	R7, 0(R6)		// "TESTFILE=1"
	ADD	$10, R7
	MOVD	R7, 8(R6)		// ""

done:
	BR	_rt0_s390x_linux(SB)

// func hasInit() bool
TEXT ·hasInit(SB),NOSPLIT,$0-1
	MOVD	$initCalled<>(SB), R4
	MOVBZ	0(R4), R5
	MOVB	R5, ret+0(FP)
	RET
