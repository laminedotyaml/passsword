# passsword

[![CI](https://github.com/laminedotyaml/passsword/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/laminedotyaml/passsword/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A small command-line toolkit to **generate**, **evaluate** and **leak-check** passwords.
The name is a pun on *pass* + *sword*, and the command is `sword`.

## Features

- **`sword generate`**: creates random passwords with Python's `secrets` module.
  Choose the length and which kinds of characters to use.
- **`sword check`**: rates a password as `WEAK`, `MEDIUM` or `STRONG`, shows an
  estimated entropy in bits and explains the reasons.
- **`sword leaked`**: checks whether a password appeared in known data breaches
  using the [Pwned Passwords](https://haveibeenpwned.com/Passwords) service, **without
  ever sending the password** (see [Privacy and security](#privacy-and-security)).
- Passwords are typed through a hidden prompt, never as command-line arguments.
- Standard library plus a single dependency (`requests`), 127 automated tests and CI.

## Requirements

- Python 3.11 or newer
- Internet access, only for `sword leaked`
- Developed and tested on Linux

## Installation

### From source (recommended for development)

```bash
git clone https://github.com/laminedotyaml/passsword.git
cd passsword
python -m venv .venv
source .venv/bin/activate
pip install -e .
sword --help
```

### As a standalone tool with pipx

[pipx](https://pipx.pypa.io/) installs command-line tools in isolated environments, so
`sword` is available anywhere in your terminal without activating a virtual environment:

```bash
pipx install git+https://github.com/laminedotyaml/passsword.git
```

## Usage

```text
sword generate   Generate a password
sword check      Evaluate the strength of a password
sword leaked     Check if a password appeared in known data breaches (needs internet)
```

Use `sword <command> --help` for the options of each command.

### Generate

```bash
sword generate                      # 16 characters, all kinds of characters
sword generate -s 24                # 24 characters
sword generate --no-symbol          # no symbols
sword generate -s 12 --no-number --no-symbol
```

| Option | Meaning |
|---|---|
| `-s`, `--size SIZE` | Password length (default: 16) |
| `--no-uppercase` | Exclude uppercase letters |
| `--no-lowercase` | Exclude lowercase letters |
| `--no-number` | Exclude digits |
| `--no-symbol` | Exclude symbols |

Every kind of character you keep is guaranteed to appear at least once, and the result
is shuffled using the operating system's randomness. The command fails with a clear
message if the size is zero or negative, if every kind is excluded, or if the size is
smaller than the number of kinds kept.

### Check

The password is typed in a hidden prompt:

```text
$ sword check
Password:
WEAK
Entropy: 4.7 bits (estimated)
Estimated entropy: 4.7 bits and recommended minimum 60 bits
consider adding: uppercase, number, symbol
11 of 12 characters are predictable
```

```text
$ sword check
Password:
STRONG
Entropy: 62.0 bits (estimated)
The password is strong
```

### Leaked

```text
$ sword leaked
Password:
This password appeared 52,373,976 times in known data breaches. Do not use it.
```

```text
$ sword leaked
Password:
This password was not found in known data breaches. That does not prove it is safe.
```

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Success (for `leaked`: the password was **not** found) |
| `1` | Error: invalid input, no network, or the service failed |
| `2` | `leaked` only: the password **was** found in a breach |

Errors are printed to `stderr` as `[ERROR]: ...`, so the codes are easy to use in scripts.

## How the strength check works

`sword check` combines four independent rules and keeps the **lowest** result.

| Rule | What it does |
|---|---|
| **Length floor** | Fewer than 8 characters is `WEAK`. From 8 to 11 it can be at most `MEDIUM`. Only 12 or more can reach `STRONG`. |
| **Entropy** | `effective length x log2(pool size)`, in bits. Below 40 bits is `WEAK`, from 40 to 59.9 is `MEDIUM`, 60 or more is `STRONG`. |
| **Predictable characters** | A character that repeats the previous one (`aa`) or continues a sequence (`ab`, `21`) adds nothing new. Those characters are removed from the *effective length*. Case is ignored. |
| **Common passwords** | A built-in list of very common passwords. A match is always `WEAK`. Trailing digits and symbols are ignored, so `Password123!` is caught as `password`. |

The **pool size** is the sum of the kinds of characters present:

| Kind | Size |
|---|---|
| Uppercase letters | 26 |
| Lowercase letters | 26 |
| Digits | 10 |
| Symbols | 33 (32 ASCII punctuation characters plus the space) |

Accented letters such as `ç` and `í` count as lowercase (or uppercase), and any other
character counts as a symbol.

### Limitations

- The entropy is an **optimistic estimate**: it assumes every character was chosen at
  random. Passwords chosen by people are usually easier to guess.
- Only repetitions and neighbouring characters are detected. Keyboard patterns
  (`qwerty`), repeated blocks (`a1a1a1`), dictionary words, names and "leet speak" are not.
- The common-passwords list is a small sample. Use `sword leaked` for a check against
  billions of real leaked passwords.

## Privacy and security

- **Hidden input.** Passwords are read with `getpass`. They never appear on the screen,
  in the shell history or in process listings, because they are not command-line arguments.
- **Nothing is printed or logged.** The tool never prints, stores or logs a password.
- **`sword leaked` uses k-anonymity.** The password is hashed locally with SHA-1 and only
  the first 5 characters of the hash are sent to the service. The service answers with
  every hash suffix that starts with those 5 characters, and the comparison happens on
  your machine. The password and the full hash never leave your computer.
  Padding is requested, so the size of the response does not reveal anything either.
- **Why SHA-1?** The Pwned Passwords service is built on it. It is used here only for
  lookup. SHA-1 is **not** a good choice for storing passwords.
- **"Not found" is not "safe".** A password missing from the breach list can still be weak.
  Combine `sword leaked` with `sword check`.
- Generated passwords use the `secrets` module, which is designed for security purposes.

## Development

```bash
pip install -e ".[dev]"
pytest -v                          # run the tests
ruff check src tests               # lint
ruff format --check src tests      # formatting
```

The test suite has 127 tests. The `leaked` tests use a fake HTTP session, so they run
**without internet access** and do not depend on the real service.

A GitHub Actions workflow runs the linter, the formatting check and the tests on
Python 3.11, 3.12, 3.13 and 3.14 for every push to `main` and every pull request.

### Project layout

```text
src/passsword/
    cli.py                argument parsing and command handlers
    generate.py           password generator
    evaluate.py           strength evaluator (PasswordEvaluator, Assessment)
    levels.py             Level enum (WEAK, MEDIUM, STRONG)
    common_passwords.py   small list of very common passwords
    leaked.py             Pwned Passwords client (PwnedPasswordsChecker)
tests/
    test_generate.py
    test_evaluator.py
    test_leaked.py
.github/workflows/ci.yml
```

## Roadmap

- `sword start`: an interactive session with an animated logo, a short guide and its own
  prompt (`sword>`), closed with `end`.
- Automated tests for the command-line interface (messages and exit codes).

## License

Released under the MIT License. See [LICENSE](LICENSE).
