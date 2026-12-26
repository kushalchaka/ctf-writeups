[Back to the list](../README.md)

# Return-oriented programming

I wrote a 32-bit and a 64-bit solution for each of the first five levels. ROP 2 is probably the easiest pair to read side by side. Both scripts do the same file I/O, but the 64-bit one spends a lot more time getting the arguments into the right registers.

## Paired challenges

| Challenge | Sources | What the chain does |
| :--- | :--- | :--- |
| ROP 1 · Code reuse | [32-bit](1-code-reuse-32.py) · [64-bit](1-code-reuse-64.py) | Reuses a string already present in the binary. A symbolic link gives that string a second meaning as a file path. |
| ROP 2 · File I/O | [32-bit](2-file-io-32.py) · [64-bit](2-file-io-64.py) | Reads a path and returns the file contents through ordinary I/O functions. The same writable region holds the path first and the contents later. |
| ROP 3 · Page permissions | [32-bit](3-mprotect-32.py) · [64-bit](3-mprotect-64.py) | Changes the permissions of a page containing a global buffer. The buffer address and the start of its memory page are different values. |
| ROP 4 · String construction | [32-bit](4-build-path-32.py) · [64-bit](4-build-path-64.py) | Assembles a path in writable memory from individual bytes already present in the binary. The file operations then resemble ROP 2. |
| ROP 5 · Library disclosure | [32-bit](5-libc-leak-32.py) · [64-bit](5-libc-leak-64.py) | Uses a runtime library address to account for ASLR. The first and second inputs depend on the same library mapping. |

## Comparing the builds

| In these Linux builds | i386 | x86-64 |
| :--- | :--- | :--- |
| Pointer width | 4 bytes | 8 bytes |
| First integer or pointer arguments | Stack | Registers |
| Recurring task between calls | Advance past old arguments | Restore the registers the next call expects |
