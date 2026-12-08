# Security policy

## Reporting a vulnerability

Report a vulnerability privately, through GitHub's
[private vulnerability reporting](https://github.com/eyildizemre/migr/security/advisories/new),
not in a public issue.

Include what is needed to see it happen: the output of `migr --version`, the
distribution, the command, and what it did. If a backup triggers it, describe
how to make one that does, or attach one made for the report; never send a
backup of your own files.

Fixes are released as a new version, and the advisory is published with it.

## Supported versions

Only the latest release gets fixes.

## Scope

A restore runs as root and reads a backup from a removable drive, so the
boundary that matters most is the backup itself. In scope, for example:

- a backup, a damaged or crafted one included, that makes migr read or write
  anything outside the backup and the home it restores, or follow a link out
  of them;
- a name from a backup's lists, such as `packages.txt`, that reaches the
  package manager as anything but a name to install, an option for instance;
- a restored or backed-up file left readable or writable by another user, or
  owned by the wrong one;
- a secret written somewhere migr does not say it writes it, such as a log;
- anything a user without root can make a `sudo migr` run do.

Out of scope, by design: a backup is not signed or encrypted, so anyone who
can write to the drive can change the files a restore brings back, and the
`migr` that `--include-self` puts in the backup. The README says so under
"What migr does not do".
