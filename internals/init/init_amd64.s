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

#define SYS_read  0
#define SYS_open  2
#define SYS_close 3

// initCalled is set to 1 by Init and reported by hasInit.
GLOBL initCalled<>(SB), NOPTR, $1

DATA testfilePath<>+0(SB)/8, $"testfile"
DATA testfilePath<>+8(SB)/8, $".txt\x00\x00\x00\x00"
GLOBL testfilePath<>(SB), RODATA|NOPTR, $16

DATA testfileEnv<>+0(SB)/8, $"TESTFILE"
DATA testfileEnv<>+8(SB)/8, $"=1\x00\x00\x00\x00\x00\x00"
GLOBL testfileEnv<>(SB), RODATA|NOPTR, $16

// Init is the program entry point, used in place of _rt0_amd64_linux by
// linking with -E=github.com/canonical/pebble/internals/init.Init.
//
// It runs before the Go runtime exists: there is no g, no TLS and no Go
// stack, so it may only use raw syscalls and the kernel-provided stack:
//
//	0(SP)                argc
//	8(SP)                argv[0..argc-1]
//	8+8*argc(SP)         NULL
//	16+8*argc(SP)        envp[0..], NULL, auxv...
TEXT ·Init(SB),NOSPLIT|NOFRAME,$0-0
	MOVB	$1, initCalled<>(SB)

	// fd = open("testfile.txt", O_RDONLY)
	MOVQ	$SYS_open, AX
	LEAQ	testfilePath<>(SB), DI
	XORL	SI, SI
	XORL	DX, DX
	SYSCALL
	TESTQ	AX, AX
	JLT	done
	MOVQ	AX, R8			// fd; preserved across SYSCALL

	// n = read(fd, buf, 16), with buf a scratch area below the stack.
	SUBQ	$16, SP
	XORL	AX, AX			// SYS_read
	MOVQ	R8, DI
	MOVQ	SP, SI
	MOVQ	$16, DX
	SYSCALL
	MOVQ	AX, R9			// n (or -errno)
	MOVQ	0(SP), R10		// first 8 bytes read
	ADDQ	$16, SP

	// close(fd)
	MOVQ	$SYS_close, AX
	MOVQ	R8, DI
	SYSCALL

	// The file must be exactly "1", optionally followed by a newline.
	CMPQ	R9, $1
	JLT	done
	CMPB	R10, $'1'
	JNE	done
	CMPQ	R9, $1
	JEQ	setenv
	CMPQ	R9, $2
	JNE	done
	SHRQ	$8, R10
	CMPB	R10, $'\n'
	JNE	done

setenv:
	// Prepend "TESTFILE=1" to envp. Slide argc, argv and argv's NULL
	// terminator down one word, which frees the slot directly before
	// envp[0], and store the new entry there. Being first, it takes
	// precedence over any TESTFILE already in the environment.
	MOVQ	0(SP), CX
	ADDQ	$2, CX			// argc + argv[argc] + NULL
	MOVQ	SP, SI
	SUBQ	$8, SP
	MOVQ	SP, DI
	CLD
	REP; MOVSQ
	LEAQ	testfileEnv<>(SB), AX
	MOVQ	AX, 0(DI)		// DI is now the freed slot

done:
	// rt0_go realigns the stack itself, so the odd word is harmless.
	JMP	_rt0_amd64_linux(SB)

// func hasInit() bool
TEXT ·hasInit(SB),NOSPLIT,$0-1
	MOVBLZX	initCalled<>(SB), AX
	MOVB	AX, ret+0(FP)
	RET
