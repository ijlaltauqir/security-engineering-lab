# Journal

What each day added, newest first. Read the entry, open the files it names, then try
to answer the questions without looking.

## 2026-12-23: 02 filewatch, scan a folder into a baseline

**Built:** `filewatch baseline FOLDER -o FILE`, with 41 tests. It records the SHA-256,
size, mode and owner of every file. It cannot compare or sign anything yet.

**Main idea:** you cannot see that a file changed unless you know what it looked like
before. The baseline is that memory. Size and date are not enough, because both can be
faked. A SHA-256 hash changes when even one byte changes (`_read_file` in `scan.py`).

**Security point:** checking a file and then opening it are two steps. An attacker can
swap the file for a symlink between them. This is called a TOCTOU race (time of check to
time of use). The scanner opens files with `O_NOFOLLOW` and takes the size, mode and owner
from the open file. The tests do the swap on purpose. I also removed each of ten defences
one at a time, and every time the tests failed or got stuck.

**A bug found in review:** the first version compared the modification time (mtime) before
and after reading, to notice a file that changed in between. But any program can set mtime
back with `utime`. A new test showed that such a change was missed. The code now compares
ctime, which only the kernel sets.

**Can you explain it?**
1. Why does the scanner store where a symlink points, instead of hashing the file behind it?
2. What would happen with a named pipe if `O_NONBLOCK` was missing?
3. Why is it safer to write no baseline than a baseline with one file missing?

**Try it yourself:** record folders too, with their mode and owner, and add a test. Why
does a folder that everyone can write to matter?

## 2026-12-22: 01 passaudit

**Built:** the complete tool, with 51 tests.

**Main idea:** `Password1!` passes "one capital, one digit, one symbol" but is one of the
first things a cracker tries. So the tool finds patterns and counts guesses. It uses
dynamic programming to find the cheapest way to cover the password
(`_cheapest_cover` in `strength.py`).

**Security point:** `breach.py` has three results: found, not found and unknown. If the
network fails, the answer is unknown and the exit code is 3. Treating a failed check as
"safe" is a common real-world bug.

**A bug found in review:** `argparse` prints unknown arguments in its error message. A
password typed there by mistake would have been shown again in the terminal and any log. It now has a test.

**Can you explain it?**
1. Why is sending 5 characters of a SHA-1 hash safe, when sending the full hash is not?
2. Why is SHA-1 acceptable here but not for storing passwords?
3. Why does the tool refuse a password given as a command argument?

**Try it yourself:** add a pattern for dates such as `14081947`, with a test.
