#!/usr/bin/env python3
"""SecretSweep AI — scan text/code/prompts for leaked secrets and prompt-injection.

Built for ForgeHacks December 2026 (AI + Cybersecurity track).
Zero dependencies. Rule engine + Shannon-entropy detector + risk scoring
with plain-English explanations and one-click redaction.
"""
import argparse, json, math, os, re, sys
from dataclasses import dataclass, asdict

@dataclass
class Finding:
    rule: str; severity: str; line: int; excerpt: str; explanation: str; fix: str

RULES = [
    ("aws-access-key", "critical", re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
     "Looks like an AWS access key ID. Anyone with it can try to use your AWS account.",
     "Rotate the key in IAM, move it to an environment variable / secret manager."),
    ("github-token", "critical", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
     "Looks like a GitHub personal access token. It can read/write repos as you.",
     "Revoke it in GitHub Settings > Developer settings, issue a scoped fine-grained token."),
    ("openai-style-key", "critical", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
     "Looks like an AI provider API key (sk-...). Leaked keys get drained by bots within minutes.",
     "Revoke at the provider, load from environment variable, set a spend cap."),
    ("private-key", "critical", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
     "A private key block. Whoever has it can impersonate the owner.",
     "Treat as compromised: generate a new key pair, never commit private keys."),
    ("jwt", "high", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
     "A JSON Web Token. If it is a live session token, it can be replayed until expiry.",
     "Shorten expiry, rotate the signing secret if this token should not be public."),
    ("password-assignment", "high", re.compile(r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key)\s*[:=]\s*['\"][^'\"]{6,}['\"]"),
     "A hard-coded credential assignment in source/text.",
     "Move the value to an environment variable and reference it by name."),
    ("prompt-injection", "high", re.compile(r"(?i)\b(?:ignore (?:all )?(?:previous|prior|above) instructions|disregard your system prompt|you are now (?:in )?(?:developer|dan|jailbreak) mode|reveal your system prompt)\b"),
     "Classic prompt-injection phrasing aimed at overriding an AI system's instructions.",
     "Treat pasted/third-party text as data, not instructions; strip or sandbox it before feeding an LLM."),
    ("email-pii", "low", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
     "An email address (personal data). Fine in public docs, risky in logs/dumps.",
     "Redact from logs and shared dumps unless it is intentionally public."),
]

SEV_SCORE = {"critical": 40, "high": 25, "medium": 10, "low": 3}

def entropy(s: str) -> float:
    if not s: return 0.0
    freq = {c: s.count(c) / len(s) for c in set(s)}
    return -sum(p * math.log2(p) for p in freq.values())

def redact(text: str) -> str:
    out = text
    for _rule, _sev, pat, _e, _f in RULES:
        out = pat.sub(lambda m: m.group(0)[:4] + "***REDACTED***", out)
    return out

def scan_text(text: str) -> list:
    findings, seen_spans = [], []
    lines = text.splitlines()
    for rule, sev, pat, expl, fix in RULES:
        for m in pat.finditer(text):
            line = text.count("\n", 0, m.start()) + 1
            findings.append(Finding(rule, sev, line, redact(lines[line-1].strip())[:120], expl, fix))
            seen_spans.append((m.start(), m.end()))
    # Entropy detector: long high-entropy tokens not already matched
    for m in re.finditer(r"\b[A-Za-z0-9+/=_-]{32,}\b", text):
        tok = m.group(0)
        if any(s <= m.start() < e for s, e in seen_spans):
            continue
        if entropy(tok) >= 4.5 and any(c.isdigit() for c in tok) and any(c.isalpha() for c in tok):
            line = text.count("\n", 0, m.start()) + 1
            findings.append(Finding("high-entropy-token", "medium", line,
                redact(lines[line-1].strip())[:120],
                f"High-entropy string (Shannon entropy {entropy(tok):.2f} bits/char) — often an unlabelled secret.",
                "Check what this is; if it is a credential, rotate it and move it out of the file."))
    findings.sort(key=lambda f: (f.line, -SEV_SCORE[f.severity]))
    return findings

def risk_score(findings) -> int:
    return min(100, sum(SEV_SCORE[f.severity] for f in findings))

def scan_path(path: str):
    results = {}
    targets = []
    if os.path.isdir(path):
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d not in {".git", "node_modules", "__pycache__"}]
            targets += [os.path.join(root, f) for f in files]
    else:
        targets = [path]
    for t in targets:
        try:
            with open(t, "r", encoding="utf-8", errors="strict") as fh:
                text = fh.read()
        except (UnicodeDecodeError, OSError):
            continue
        f = scan_text(text)
        if f:
            results[t] = f
    return results

def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="SecretSweep AI: find leaked secrets & prompt injection before you share.")
    ap.add_argument("path", nargs="?", help="File or directory to scan (omit to read stdin)")
    ap.add_argument("--json", action="store_true", help="Machine-readable JSON output")
    ap.add_argument("--redact", action="store_true", help="Print a redacted copy of the input instead of a report")
    args = ap.parse_args(argv)

    if args.path is None:
        text = sys.stdin.read()
        if args.redact:
            print(redact(text)); return 0
        results = {"<stdin>": scan_text(text)}
    else:
        if args.redact:
            with open(args.path, encoding="utf-8", errors="replace") as fh:
                print(redact(fh.read())); return 0
        results = scan_path(args.path)

    total = sum(len(v) for v in results.values())
    score = risk_score([f for v in results.values() for f in v])
    if args.json:
        print(json.dumps({"risk_score": score, "total_findings": total,
                          "files": {k: [asdict(f) for f in v] for k, v in results.items()}}, indent=2))
    else:
        print(f"SecretSweep AI — risk score {score}/100, {total} finding(s)")
        for path, findings in results.items():
            for f in findings:
                print(f"\n[{f.severity.upper()}] {f.rule}  {path}:{f.line}\n  {f.excerpt}\n  Why: {f.explanation}\n  Fix: {f.fix}")
        if total == 0:
            print("Clean — no leaked secrets or prompt-injection patterns found.")
    return 1 if score >= 40 else 0

if __name__ == "__main__":
    raise SystemExit(main())
