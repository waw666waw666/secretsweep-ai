# SecretSweep AI

**Scan before you share.** SecretSweep AI finds leaked API keys, passwords,
private keys, session tokens, personal data, and prompt-injection text in
code, notes, logs, and pasted prompts — then explains *why each finding is
dangerous* and *how to fix it*, in plain English, and can print a redacted
copy that is safe to share.

Built solo for **ForgeHacks December 2026** (AI + Cybersecurity track).
Zero dependencies, Python 3.9+, runs fully offline — your secrets never
leave your machine, which is the whole point.

## Why

Students paste code into AI chats, push hackathon repos at 3 a.m., and share
logs in Discord. One leaked `sk-...` key gets drained by bots in minutes.
Existing scanners are built for companies (CI pipelines, dashboards, paid
plans) and just say "secret found". SecretSweep is built for a student at
the moment of sharing: one command, a risk score, a plain-English
explanation, a concrete fix, and a redacted version to paste instead.
It also flags prompt-injection phrasing in third-party text before you feed
that text to an LLM — the AI-era version of the same mistake.

## How it works

1. **Shape rules** for known credential formats: AWS access keys, GitHub
   tokens, `sk-` AI provider keys, private-key blocks, JWTs, and
   hard-coded `password = "..."` assignments.
2. **Entropy detector**: long strings with Shannon entropy ≥ 4.5 bits/char
   that match no known shape are flagged as probable unlabelled secrets.
3. **Prompt-injection rules** for instruction-override phrasing
   ("ignore all previous instructions", "reveal your system prompt", …).
4. **Risk score** 0–100 (critical 40 / high 25 / medium 10 / low 3) and a
   non-zero exit code at score ≥ 40, so it can gate a git hook or CI step.
5. **Redaction mode** prints the same text with every finding masked —
   safe to paste into a chat, issue, or forum post.

Every excerpt in the report is already redacted: the tool never echoes a
full secret back into your terminal scrollback or logs.

## Usage

```bash
python3 secretsweep.py path/to/file-or-directory   # human report
python3 secretsweep.py --json src/                  # machine-readable
python3 secretsweep.py --redact notes.txt           # safe-to-share copy
cat prompt.txt | python3 secretsweep.py             # stdin
```

Example (all values in `examples/leaky-notes.txt` are fake):

```
$ python3 secretsweep.py examples/leaky-notes.txt
SecretSweep AI — risk score 100/100, 6 finding(s)

[CRITICAL] aws-access-key  examples/leaky-notes.txt:2
  aws_key = "AKIA***REDACTED***"
  Why: Looks like an AWS access key ID. Anyone with it can try to use your AWS account.
  Fix: Rotate the key in IAM, move it to an environment variable / secret manager.
...
```

## Tests

```bash
python3 -m unittest discover -s tests -v   # 6 tests, all fake sample values
```

## Limitations (honest list)

- Shape + entropy detection can miss split/obfuscated secrets and can flag
  innocent high-entropy strings (hashes, IDs) as medium findings.
- Prompt-injection coverage is phrase-based, not semantic; it catches the
  common copy-paste attacks, not novel paraphrases.
- It detects and explains; rotating/revoking still happens at each provider.

## AI use disclosure

AI coding assistance was used to write this project during the hackathon,
as the rules allow. The detection itself is deterministic and offline by
design — a secret scanner should not send your secrets to a cloud model.
