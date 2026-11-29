	.file	"repro_mruby_ub.c"
	.text
	.section	.rodata.str1.1,"aMS",@progbits,1
.LC0:
	.string	"3.14"
.LC2:
	.string	"42"
	.section	.rodata.str1.8,"aMS",@progbits,1
	.align 8
.LC3:
	.string	"=== Venom Dynamic Evidence: mruby NULL Pointer Arithmetic UB ===\n"
	.align 8
.LC4:
	.string	"[TEST 1] mrb_str_len_to_integer(NULL, len=5, base=10)"
	.align 8
.LC5:
	.string	"  Calling with str=NULL, len=5..."
	.align 8
.LC6:
	.string	"  [NULL check reached - returning 0]"
	.section	.rodata.str1.1
.LC7:
	.string	"  Result: %ld\n\n"
	.section	.rodata.str1.8
	.align 8
.LC8:
	.string	"[TEST 2] mrb_str_len_to_dbl(NULL, len=5)"
	.align 8
.LC9:
	.string	"  Calling with s=NULL, len=5..."
	.section	.rodata.str1.1
.LC10:
	.string	"  Result: %f\n\n"
	.section	.rodata.str1.8
	.align 8
.LC11:
	.string	"[TEST 3] Normal operation (non-NULL input)"
	.section	.rodata.str1.1
.LC13:
	.string	"  to_integer(\"42\") = %ld\n"
.LC14:
	.string	"  to_dbl(\"3.14\") = %f\n"
	.section	.text.startup,"ax",@progbits
	.p2align 4
	.globl	main
	.type	main, @function
main:
.LFB58:
	.cfi_startproc
	endbr64
	subq	$24, %rsp
	.cfi_def_cfa_offset 32
	leaq	.LC3(%rip), %rdi
	call	puts@PLT
	leaq	.LC4(%rip), %rdi
	call	puts@PLT
	leaq	.LC5(%rip), %rdi
	call	puts@PLT
	movq	stdout(%rip), %rdi
	call	fflush@PLT
	leaq	.LC6(%rip), %rdi
	call	puts@PLT
	xorl	%edx, %edx
	leaq	.LC7(%rip), %rsi
	xorl	%eax, %eax
	movl	$2, %edi
	call	__printf_chk@PLT
	leaq	.LC8(%rip), %rdi
	call	puts@PLT
	leaq	.LC9(%rip), %rdi
	call	puts@PLT
	movq	stdout(%rip), %rdi
	call	fflush@PLT
	pxor	%xmm0, %xmm0
	movl	$2, %edi
	leaq	.LC10(%rip), %rsi
	movl	$1, %eax
	call	__printf_chk@PLT
	leaq	.LC11(%rip), %rdi
	call	puts@PLT
	call	__ctype_b_loc@PLT
	movq	(%rax), %rdi
	testb	$32, 105(%rdi)
	je	.L10
	xorl	%ecx, %ecx
	leaq	1+.LC2(%rip), %rdx
	testb	$32, 101(%rdi)
	je	.L2
.L3:
	leaq	.LC0(%rip), %rax
	leaq	4(%rax), %rsi
	jmp	.L5
	.p2align 5
	.p2align 4,,10
	.p2align 3
.L7:
	addq	$1, %rax
	cmpq	%rsi, %rax
	je	.L12
.L5:
	movzbl	(%rax), %edx
	testb	$32, 1(%rdi,%rdx,2)
	jne	.L7
	pxor	%xmm0, %xmm0
	cmpq	%rsi, %rax
	jnb	.L6
	movsd	.LC12(%rip), %xmm2
	jmp	.L8
	.p2align 6
	.p2align 4,,10
	.p2align 3
.L9:
	mulsd	%xmm2, %xmm0
	subl	$48, %edx
	pxor	%xmm1, %xmm1
	addq	$1, %rax
	cvtsi2sdl	%edx, %xmm1
	addsd	%xmm1, %xmm0
	cmpq	%rsi, %rax
	je	.L6
.L8:
	movsbl	(%rax), %edx
	leal	-48(%rdx), %edi
	cmpb	$9, %dil
	jbe	.L9
.L6:
	movq	%rcx, %rdx
	movl	$2, %edi
	xorl	%eax, %eax
	movsd	%xmm0, 8(%rsp)
	leaq	.LC13(%rip), %rsi
	call	__printf_chk@PLT
	movsd	8(%rsp), %xmm0
	movl	$2, %edi
	leaq	.LC14(%rip), %rsi
	movl	$1, %eax
	call	__printf_chk@PLT
	xorl	%eax, %eax
	addq	$24, %rsp
	.cfi_remember_state
	.cfi_def_cfa_offset 8
	ret
.L10:
	.cfi_restore_state
	leaq	.LC2(%rip), %rdx
.L2:
	xorl	%ecx, %ecx
	leaq	2+.LC2(%rip), %rsi
	jmp	.L4
	.p2align 5
	.p2align 4,,10
	.p2align 3
.L18:
	leaq	(%rcx,%rcx,4), %rcx
	cltq
	addq	$1, %rdx
	leaq	(%rax,%rcx,2), %rcx
	cmpq	%rsi, %rdx
	je	.L3
.L4:
	movsbl	(%rdx), %eax
	subl	$48, %eax
	cmpl	$9, %eax
	jbe	.L18
	jmp	.L3
.L12:
	pxor	%xmm0, %xmm0
	jmp	.L6
	.cfi_endproc
.LFE58:
	.size	main, .-main
	.section	.rodata.cst8,"aM",@progbits,8
	.align 8
.LC12:
	.long	0
	.long	1076101120
	.ident	"GCC: (Ubuntu 15.2.0-16ubuntu1) 15.2.0"
	.section	.note.GNU-stack,"",@progbits
	.section	.note.gnu.property,"a"
	.align 8
	.long	1f - 0f
	.long	4f - 1f
	.long	5
0:
	.string	"GNU"
1:
	.align 8
	.long	0xc0000002
	.long	3f - 2f
2:
	.long	0x3
3:
	.align 8
4:
