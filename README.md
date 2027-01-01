# leakwhy

Finds places where personal data leaves a program, and shows which commit added each one and why.

```text
$ leakwhy scan demo
MEDIUM  student_no -> console   auth.py:7
        code    print(
        when    a7b65c1  2026-04-10
        why     diagnostic: "Debug login error for transferees, see #212"
        now     closed by 925fcb9: "Fixes #212: pad old student numbers with zeros"
        advice  REMOVE. Added for debugging in a7b65c1. Issue #212 was closed by 925fcb9.
```

## Install

Needs Python 3.9 or newer and Git.

```bash
pip install -e ".[web]"     # from this folder, all languages
# or: pip install -e .       Python projects only, nothing else to download
python examples/make_demo.py demo
leakwhy scan demo
```

## Languages

| Language | Files |
|---|---|
| Python | `.py` |
| JavaScript | `.js` `.jsx` `.mjs` `.cjs`, and scripts inside `.html` |
| TypeScript | `.ts` `.tsx`, and scripts inside `.vue` `.svelte` |
| PHP | `.php` |
| Java | `.java` |
| C# | `.cs` |
| Ruby | `.rb` |
| Go | `.go` |

Python has the deepest analysis: it follows data across files. The others follow data inside one file.

## Use

| Command | What it does |
|---|---|
| `leakwhy scan [PATH]` | Scan a folder or a file |
| `--no-history` | Skip Git, only report leaks |
| `--format json` / `--format sarif` | Output for other tools |
| `--fail-on high` / `any` / `never` | Which findings make the exit code 1 |
| `--ai MODEL` | Explain with a local [Ollama](https://ollama.com) model |

Exit codes: `0` nothing to report, `1` findings, `2` wrong path or option.

To accept a finding, write the reason on the same line:

```python
print(email)  # leakwhy: allow the user asked to see their own address
```

An `allow` without a reason is ignored.

## What it can and cannot do

- It reads code and never runs it. Nothing leaves your computer.
- It recognizes personal data by name, in English and Filipino. A value called `x` is missed unless it came from a named field.
- It does not read SQL files or page templates such as Blade and Jinja. It does not check who is allowed to open a page.
- When a commit message gives no reason, it says so. It does not guess.
- It is a development aid, not legal advice about the Data Privacy Act.

Measured results, including the mistakes, are in `eval/results`.

## Test

```bash
pip install -e '.[dev,web]'
pytest
```
