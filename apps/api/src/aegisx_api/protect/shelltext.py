"""Tell the commands a shell will RUN from text it merely handles.

`bash -c "cat > test.py <<EOF … EOF"` carries the whole file in its command line, and
`grep 'bash -i >& /dev/tcp/…' logs` carries the pattern it looks for. Scoring that text
as if it were commands paused a developer's shell for writing a test file. Only text
that reaches a shell counts as commands; a heredoc fed to an interpreter is program
*content* (worth an alert, not proof that the behavior is happening).
"""

from __future__ import annotations

import re

MAX_TEXT = 256 * 1024
_HEREDOC = re.compile(r"<<-?\s*(?P<quote>['\"\\]*)(?P<tag>[A-Za-z_]\w*)['\"]*")
_SHELL = re.compile(r"(?:^|[\s/|;&(])(?:ba|da|z|k|a)?sh\b(?!\w|\.)|\bssh\b|\bxargs\b")
_INTERPRETER = re.compile(r"(?:^|[\s/|])(python|perl|ruby|node|php|lua)[\d.]*\b")
_INTO_SHELL = re.compile(r"\|\s*(?:sudo\s+)?(?:/\S*/)?(?:ba|da|z|k|a)?sh\b")
_STATEMENT = re.compile(r";|&&|\|\||\n")
# Commands whose quoted arguments are data (searched for, printed, recorded).
_DATA_COMMAND = re.compile(
    r"(?:^|(?<=[;&|(\n]))(?P<head>\s*(?:\S*/)?(?:grep|egrep|fgrep|rg|ag|echo|printf|git|sed)\s"
    r"(?:[^'\";&|\n]|'[^']*'|\"(?:\\.|[^\"\\])*\")*)"
)
_QUOTED = re.compile(r"'[^']*'|\"(?:\\.|[^\"\\])*\"")
# `$(…)` and backticks inside double quotes still run.
_SUBSTITUTION = re.compile(r"\$\(|`")


def split_heredocs(text: str) -> tuple[str, list[tuple[str, str]]]:
    """(commands, [(interpreter, body)]): heredoc bodies that are written to files are
    dropped, bodies a shell executes stay in the commands, bodies an interpreter
    executes are returned separately."""
    lines = text[:MAX_TEXT].split("\n")
    out: list[str] = []
    programs: list[tuple[str, str]] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        out.append(line)
        index += 1
        for match in _HEREDOC.finditer(line):
            body: list[str] = []
            while index < len(lines) and lines[index].strip().strip("'\"") != match["tag"]:
                body.append(lines[index])
                index += 1
            index += 1  # the closing tag
            before = _STATEMENT.split(line[: match.start()])[-1]
            after = line[match.end():]
            interpreter = _INTERPRETER.search(before)
            if _INTO_SHELL.search(after) or (not interpreter and _SHELL.search(before)):
                out.extend(body)
            elif interpreter:
                programs.append((interpreter[1], "\n".join(body)))
            elif not match["quote"]:
                # Unquoted heredoc: the shell expands $(…) in it while writing the file.
                out.extend(b for b in body if _SUBSTITUTION.search(b))
    return "\n".join(out), programs


def _blank(match: re.Match[str]) -> str:
    quoted = match[0]
    if quoted[0] == '"' and _SUBSTITUTION.search(quoted):
        return quoted
    return quoted[0] + quoted[0]


def without_data_arguments(text: str) -> str:
    """Blank the quoted text of grep/echo/git…, unless that output is piped to a shell."""

    def replace(match: re.Match[str]) -> str:
        rest = text[match.end():].split("\n", 1)[0]
        if _INTO_SHELL.search(rest):
            return match[0]
        return _QUOTED.sub(_blank, match["head"])

    return _DATA_COMMAND.sub(replace, text)


def runnable(payload: str) -> tuple[str, list[tuple[str, str]]]:
    """What a `sh -c` payload would really run, plus programs fed to interpreters."""
    # `'"'"'` is how tools embed a single quote inside a single-quoted eval.
    commands, programs = split_heredocs(payload.replace("'\"'\"'", "'"))
    return without_data_arguments(commands), programs
