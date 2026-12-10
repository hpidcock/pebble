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

// Init is the program entry point, used in place of _rt0_arm64_linux by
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
	MOVD	$1, R9
	MOVB	R9, initCalled<>(SB)

	// fd = openat(AT_FDCWD, "testfile.txt", O_RDONLY, 0)
	MOVD	$AT_FDCWD, R0
	MOVD	$testfilePath<>(SB), R1
	MOVD	$0, R2
	MOVD	$0, R3
	MOVD	$SYS_openat, R8
	SVC
	CMP	$0, R0
	BLT	done
	MOVD	R0, R19			// fd

	// n = read(fd, buf, 16), with buf a scratch area below the stack.
	SUB	$16, RSP
	MOVD	RSP, R1
	MOVD	$16, R2
	MOVD	$SYS_read, R8
	SVC
	MOVD	R0, R20			// n (or -errno)
	MOVBU	0(RSP), R21
	MOVBU	1(RSP), R22
	ADD	$16, RSP

	// close(fd)
	MOVD	R19, R0
	MOVD	$SYS_close, R8
	SVC

	CMP	$1, R20
	BEQ	first
	CMP	$2, R20
	BNE	done
	CMP	$'\n', R22
	BNE	done
first:
	CMP	$'1', R21
	BNE	done

	MOVD	0(RSP), R9
	ADD	$2, R9			// argc + argv[argc] + NULL
	MOVD	RSP, R10		// src
	SUB	$16, RSP
	MOVD	RSP, R11		// dst
copy:
	MOVD.P	8(R10), R12
	MOVD.P	R12, 8(R11)
	SUBS	$1, R9
	BNE	copy
	MOVD	$testfileEnv<>(SB), R12
	MOVD	R12, 0(R11)		// "TESTFILE=1"
	ADD	$10, R12
	MOVD	R12, 8(R11)		// ""

done:
	JMP	_rt0_arm64_linux(SB)

// func hasInit() bool
TEXT ·hasInit(SB),NOSPLIT,$0-1
	MOVBU	initCalled<>(SB), R0
	MOVB	R0, ret+0(FP)
	RET
