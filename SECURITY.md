# Security policy

## Reporting a vulnerability

Please report security problems privately, not in a public issue. On GitHub, open the repository's **Security**
tab and choose **Report a vulnerability**.

Say which version you used and on which distribution, attach the role file if you can, and describe what a member
of a role could do that they shouldn't be able to. We try to answer within two weeks. This is a small project, so
we can't promise how fast a fix will follow.

## Supported versions

Only the latest release gets fixes.

## What counts

selsudo aims to be clearly better than plain sudo. It doesn't aim to close every possible hole.

These are security problems we want to hear about:

- a role can read, change or run something that its role file doesn't grant, in a way not listed below;
- a full-root role can reach a denied path directly, for example by reading or relabeling it;
- `generate` accepts a role file it should refuse, without `--force`;
- `check` reports a server as fine when a role on it isn't confined;
- someone can use `selsudo web` without the sign-in it was started with, or make it write or push something
  other than a role file.

These are known and documented, so they aren't treated as vulnerabilities:

- the gaps in [section 6 of the README](README.md#6-what-selsudo-does-not-protect-against), including the
  indirect ways a full-root role has to its denied paths;
- what a role gets from a role file built with `generate --force`;
- anyone who reaches `selsudo web` started with `--login off` being able to propose role files;
- weaknesses in sudo, SELinux, PAM, systemd or the distribution's policy themselves. Report those to the project
  they belong to.

If you're not sure which side something falls on, report it privately and we'll sort it out.
