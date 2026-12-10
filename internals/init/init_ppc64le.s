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

// Init is the program entry point, used in place of _rt0_ppc64le_linux by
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
//
// That layout is what the kernel (and the musl loader) provide. An ELFv2
// loader such as glibc's instead enters with R3 = argc, R4 = argv and a NULL
// word at 0(R1); see _main in runtime/rt0_linux_ppc64x.s. In that case the
// argv block is slid down in place and R4 is adjusted rather than R1.
TEXT ·Init(SB),NOSPLIT|NOFRAME,$0-0
	// Syscalls clobber R3-R12, so keep the loader's argc/argv safe.
	MOVD	R3, R14
	MOVD	R4, R15

	MOVD	$1, R5
	MOVB	R5, initCalled<>(SB)

	// fd = open("testfile.txt", O_RDONLY, 0)
	MOVD	$testfilePath<>(SB), R3
	MOVD	$0, R4
	MOVD	$0, R5
	SYSCALL	$SYS_open
	BVS	done
	MOVD	R3, R16			// fd

	// n = read(fd, buf, 16), with buf a scratch area below the stack.
	SUB	$16, R1
	MOVD	R1, R4
	MOVD	$16, R5
	SYSCALL	$SYS_read
	BVC	2(PC)
	MOVD	$0, R3
	MOVD	R3, R17			// n (0 on error)
	MOVBZ	0(R1), R18
	MOVBZ	1(R1), R19
	ADD	$16, R1

	// close(fd)
	MOVD	R16, R3
	SYSCALL	$SYS_close

	CMP	R17, $1
	BEQ	first
	CMP	R17, $2
	BNE	done
	CMP	R19, $'\n'
	BNE	done
first:
	CMP	R18, $'1'
	BNE	done

	MOVD	0(R1), R5
	CMP	R5, $0
	BEQ	inreg

	// Arguments on the stack: move argc, argv and its NULL.
	ADD	$2, R5
	MOVD	R1, R6			// src
	SUB	$16, R1
	BR	slide

inreg:
	// Arguments in registers: move argv and its NULL.
	ADD	$1, R14, R5
	MOVD	R15, R6			// src
	SUB	$16, R15

slide:
	SUB	$16, R6, R7		// dst
copy:
	MOVD	0(R6), R8
	MOVD	R8, 0(R7)
	ADD	$8, R6
	ADD	$8, R7
	SUB	$1, R5
	CMP	R5, $0
	BNE	copy
	MOVD	$testfileEnv<>(SB), R8
	MOVD	R8, 0(R7)		// "TESTFILE=1"
	ADD	$10, R8
	MOVD	R8, 8(R7)		// ""

done:
	MOVD	R14, R3
	MOVD	R15, R4
	MOVD	$_rt0_ppc64le_linux(SB), R12
	MOVD	R12, CTR
	BR	(CTR)

// func hasInit() bool
TEXT ·hasInit(SB),NOSPLIT,$0-1
	MOVBZ	initCalled<>(SB), R3
	MOVB	R3, ret+0(FP)
	RET
