"""Generate BPF and Ruby constants from the same native Linux ABI."""
import os
from pathlib import Path
import re
import shlex
import subprocess

cc = shlex.split(os.environ.get("CC", "cc"))
headers = """
#if !defined(__linux__) || !(defined(__x86_64__) || defined(__aarch64__)) || !defined(__LP64__)
#error Expected native x86-64 or arm64 Linux
#endif
#include <asm/unistd.h>
#include <asm/fcntl.h>
#include <errno.h>
"""
macros = subprocess.check_output(cc + ["-E", "-dM", "-"], input=headers, text=True)
names = set(re.findall(r"^#define (\w+) ", macros, re.M))
calls = sorted(n for n in names if n.startswith("__NR_") and n not in
               {"__NR_syscalls", "__NR_arch_specific_syscall"})
errors = sorted(n for n in names if re.fullmatch(r"E[A-Z0-9]+", n) and n not in
                {"EWOULDBLOCK", "EDEADLOCK", "ENOTSUP", "EFSBADCRC", "EFSCORRUPTED"})
# Composite flags precede their components.
flags = """O_TMPFILE O_SYNC O_CREAT O_EXCL O_NOCTTY O_TRUNC O_APPEND O_NONBLOCK
O_DSYNC O_DIRECT O_LARGEFILE O_DIRECTORY O_NOFOLLOW O_NOATIME O_CLOEXEC O_PATH FASYNC""".split()

# Let the native compiler evaluate expressions and macro aliases.
lines = [headers, "#include <stdio.h>", "int main(void) {"]
for name in calls + errors + flags:
    lines.append(f'printf("{name} %ld\\n", (long){name});')
lines.append("}")
subprocess.run(cc + ["-x", "c", "-", "-o", "build/abi"], input="\n".join(lines),
               text=True, check=True)
values = dict(line.split() for line in subprocess.check_output(["build/abi"], text=True).splitlines())
numbers = ["openat", "read", "write", "exit", "exit_group"]
ticks = os.sysconf("SC_CLK_TCK")
if 1_000_000_000 % ticks:
    raise ValueError("unsupported clock tick rate")
Path("build/numbers.h").write_text(f"#define NS_PER_CLOCK_TICK {1_000_000_000 // ticks}ULL\n" + "".join(
    f"#define NR_{name.upper()} {values['__NR_' + name]}\n" for name in numbers
))

ruby = ["module ABI", f"  CLOCK_TICKS = {ticks}"]
for table, keys in [("CALLS", calls), ("ERRORS", errors), ("FLAGS", flags)]:
    ruby.append(f"  {table} = {{")
    for key in keys:
        label = key.removeprefix("__NR_") if key != "FASYNC" else "O_ASYNC"
        ruby.append(f'    {values[key]} => "{label}",')
    ruby.append("  }")
ruby.extend([f"  CREATE = {values['O_CREAT']}", f"  TMPFILE = {values['O_TMPFILE']}", "end"])
Path("generated/abi.rb").write_text("\n".join(ruby) + "\n")
