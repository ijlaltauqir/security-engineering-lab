# Journal

What each day added, newest first. Read the entry, open the files it names, then try
to answer the questions without looking.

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
