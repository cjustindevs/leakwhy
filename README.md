# leakwhy

Finds places where personal data leaves a program, and shows which commit added each one and why.

<p align="center"><img src="docs/demo.png" alt="Terminal output of leakwhy scan: a leaked student number, the commit that added it, and the advice to remove it" width="820"></p>

## About

Apps often send more personal data than they should: an email in a log, or a student number in a web address. leakwhy reads the source code, follows that data to the place where it leaves the program, and uses the Git history to find the commit that added it. It then suggests a fix.

It runs in the terminal and on your own computer. It is a personal side project.

## Install

Needs Python 3.9 or newer and Git.

```bash
git clone https://github.com/cjustindevs/leakwhy.git
cd leakwhy
pip install -e ".[web]"
python examples/make_demo.py demo
leakwhy scan demo
```

For Python projects only, `pip install -e .` is enough and downloads nothing else.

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

## How well it works

| Test | Result |
|---|---|
| 60 Python cases, first run | 29 of 39 leaks found, 4 false alarms |
| 70 cases in the other 7 languages, first run | 39 of 42 leaks found, 1 false alarm |
| 25 scripted Git histories | Right commit in 25, `git blame` in 19 |
| Sample of findings in 12 large open-source projects | 36 of 48 were real (75%) |

The cases were written for this project, so treat them as a starting point. The full method, the mistakes and the limits are in the [paper](docs/leakwhy-documentation.pdf).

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

## Credits

Made by [Carl Justin Lumanglas](https://github.com/cjustindevs), BSIT student at Divine Word College of Calapan, with help from Claude, an AI assistant. MIT license.
