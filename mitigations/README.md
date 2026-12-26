[Back to the list](../README.md)

# Binary mitigations

Stack Cookie 2 took a little extra care with timing. My script starts the program twice, and the clock can tick over to the next second between runs. That's why I check the time again after the first run.

## Data execution prevention

| Source | Technique | Notes |
| :--- | :--- | :--- |
| [DEP 1](dep-path-hijack.py) | Code reuse | An existing helper launched a command by name. The process's search path determined which executable that name resolved to. |
| [DEP 2](dep-ret2libc.py) | Return to libc | The stack held data for the call. The instructions that performed the work were already in the C library. |
| [DEP 3](dep-canary-leak.py) | Disclosure and code reuse | The program echoed bytes beyond the name field, including part of its stack cookie. Its own functions handled the remaining I/O. |
| [Ret No System](ret2execve.py) | Library calls | This variant ruled out the usual command helper. The solution used a different process-launch interface with its own argument layout. |

## Stack cookies

| Source | Technique | Notes |
| :--- | :--- | :--- |
| [Stack Cookie 1](fixed-canary.py) | Fixed guard | The program used the same cookie on every run, so the value was already known when the check ran. |
| [Stack Cookie 2](time-canary.py) | Time-seeded guard | The cookie came from C's `rand()`, seeded with the time in seconds. |
| [Stack Cookie 3](canary-overread.py) | Over-read | The greeting sometimes included guard bytes after the supplied name. A short greeting left the value incomplete, which explains the retries in the script. |
| [Here's a Cookie](printed-canary.py) | Direct disclosure | The challenge printed the guard in its own output. I could read it before the check ran. |

## Address randomization

| Source | Technique | Notes |
| :--- | :--- | :--- |
| [ASLR 1](aslr-buffer-leak.py) | Direct disclosure | The program printed the current location of its stack buffer. The address could change every run without affecting the result. |
| [ASLR 2](aslr-stack-offset.py) | Relative addressing | One of several printed pointers belonged to the stack. Its distance from the input stayed constant in this build. |
| [ASLR 3](aslr-overread.py) | Stack over-read | The greeting contained data beyond the end of the name. A stack pointer from that output described the layout for a second input in the same process. |
| [ASLR 4](aslr-printf-leak.py) | Library disclosure | The address of `printf` moved with the rest of libc. Its position within that particular library build stayed fixed. |
| [ASLR 5](aslr-check-leak.py) | Diagnostic output | I found the library address in the output of a separate check function. |

The library-relative calculations show up again in [ROP 5](../rop/README.md#paired-challenges).
