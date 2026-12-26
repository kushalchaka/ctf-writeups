[Back to the list](../README.md)

# Shellcode

I wrote most of these twice, once for i386 and once for amd64. The short versions ended up being 10 and 11 bytes for the first stage. The second stage is mostly code I'd already written for the earlier levels.

## Encoding and size

| Challenge | Sources | Notes |
| :--- | :--- | :--- |
| Shellcode | [32-bit](basic-32.py) · [64-bit](basic-64.py) | My first versions. Most of the differences are in the registers and how each build makes a system call. |
| Nonzero | [32-bit](null-free-32.py) · [64-bit](null-free-64.py) | Some ordinary instructions contain zero bytes in their machine encoding, even when the value they represent is nonzero. I used alternate encodings for those values. |
| Short | [32-bit](short-stager-32.py) · [64-bit](short-stager-64.py) | The first input only had room for a small loader. I split the work across two reads. |
| ASCII | [32-bit](ascii-32.py) · [64-bit](ascii-64.py) | The character filter limited the available instruction bytes. The code constructs values at runtime from the permitted bytes. |

## Where the input lives

| Challenge | Sources | Notes |
| :--- | :--- | :--- |
| Stack buffer | [32-bit](stack-buffer-32.py) · [64-bit](stack-buffer-64.py) | The 32-bit program printed its buffer address. My 64-bit notes use a crash dump to identify the corresponding region. |
| Use `envp` | [32-bit](env-payload-32.py) · [64-bit](env-payload-64.py) | Environment strings occupied a separate part of the initial stack, outside the small input buffer. |
| No `envp` | [32-bit](argv-payload-32.py) · [64-bit](argv-payload-64.py) | The program erased the environment. The command-line arguments survived that cleanup. |
| No `envp` or `argv` | [32-bit](stack-stager-32.py) · [64-bit](stack-stager-64.py) | With both sets of strings gone, the remaining input space made this another two-stage problem. |
| Where? | [32-bit](buffer-pivot-32.py) · [64-bit](buffer-pivot-64.py) | The program reported the buffer's location. I had to adjust the offsets for the 64-bit build. |
| Where? 2 | [32-bit](buffer-search-32.py) · [64-bit](buffer-search-64.py) | A crash dump contained multiple copies of the same input. I had to figure out which one was on the stack. |

## Special constraints

| Challenge | Technique | Notes |
| :--- | :--- | :--- |
| [Stack Overflow RNG](random-offset.py) | Variable layout | The amount of padding varied between runs. The program printed the random value responsible for the variation. |
| [No Syscall](signal-leak-32.py) | Exit-status side channel | The program restricted direct output, but different comparisons still produced distinguishable termination signals. Those signals carried one bit of information at a time. |
