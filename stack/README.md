[Back to the list](../README.md)

# Stack overflows

BOF 08 worked consistently in one environment and failed in another. That's why there's a loop over environment sizes in the script. When you can only change one byte of a pointer, a small shift in the stack layout matters a lot.

## Local variables and returns

| Source | Technique | Notes |
| :--- | :--- | :--- |
| [BOF 00](00-locals-32.py) | Adjacent locals | An oversized input changed two values that the program checked together. |
| [BOF 01](01-locals-64.py) | Wider locals | The 64-bit build widened both values and changed the spacing in the frame. |
| [BOF 02](02-ret2win-32.py) | Return to win | The checks on local data and the saved return address both mattered. The target function already existed in the binary. |
| [BOF 03](03-ret2win-64.py) | 64-bit return to win | I had to account for two different local checks here. The function address shows up twice in my input, once at either end. |
| [BOF 04](04-return-copy.py) | Redundant return address | The program kept a second copy of its return address in the same writable frame. The overflow reached the copy and the original. |
| [BOF 11](11-ret2win.py) | Direct return overwrite | The saved return address alone determined which function ran next. |

## Frame pointers

| Source | Technique | Notes |
| :--- | :--- | :--- |
| [BOF 05](05-pivot-32.py) | Stack pivot | A corrupted saved frame pointer changed which part of the stack the caller treated as its frame. |
| [BOF 06](06-pivot-64.py) | 64-bit stack pivot | The same idea carried over to a wider saved pointer and wider stack entries. |
| [BOF 07](07-partial-pivot-32.py) | Partial overwrite | One byte of the saved frame pointer could change while the high bytes stayed intact. |
| [BOF 08](08-partial-pivot-64.py) | Layout sensitivity | In the 64-bit version, even a change in the size of the environment affected where that one byte pointed. |
| [BOF 10](10-frame-pivot.py) | Frame restoration | I used the crash dump to see where the restored frame landed inside my input. |

## UTF-8 and interpreters

| Source | Technique | Notes |
| :--- | :--- | :--- |
| [BOF 09](09-utf8-overflow.py) | UTF-8 validation | The validator counted emoji differently from the byte buffer. An incomplete final character exposed the boundary between those two interpretations. |
| [BOF 13](13-tape-overflow.py) | Unchecked tape pointer | The interpreter let its data pointer move past the tape. Writes then affected the interpreter's own stack frame. |
| [BOF 14](14-tape-canary.py) | Out-of-bounds read and write | The protected version added a stack canary. The tape also supported output, so the interpreter exposed the value it checked on return. |
