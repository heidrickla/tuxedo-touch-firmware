#!/usr/bin/env python3
"""Maintainer-only message convention; contributors are exempt after merge too."""
import subprocess
import sys


def git_log(*arguments):
    return subprocess.run(
        ["git", "log", "--all", *arguments], check=True, text=True,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    ).stdout


def main():
    # The handle is already public in the repository history. Resolve its
    # author emails from Git rather than embedding addresses in source, so an
    # alternate display name using the same address is covered. This is a
    # commit-message convention, not an identity/authentication mechanism.
    emails = set(git_log("--regexp-ignore-case", "--author=^heidrickla <",
                         "--format=%ae").splitlines())
    if not emails:
        print("No maintainer author identity in history; contribution is exempt")
        return 0
    # Fixed strings plus angle brackets match the author email, not an email
    # fragment or a co-author in the message. All refs remain covered.
    matches = git_log(
        "--fixed-strings", "--regexp-ignore-case", "--format=%H",
        *(f"--author=<{email}>" for email in sorted(emails)),
        "--grep=co-authored-by", "--grep=generated with claude",
        "--grep=noreply@anthropic",
    ).splitlines()
    if matches:
        print(f"{len(matches)} maintainer commit(s) contain prohibited attribution: "
              + ", ".join(commit[:12] for commit in matches))
        return 1
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except subprocess.CalledProcessError as exc:
        print(f"Unable to inspect Git history (exit {exc.returncode})", file=sys.stderr)
        sys.exit(2)
