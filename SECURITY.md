# Security policy

binCFI is a research prototype and is not ready for production use. Only the latest version on `main` is maintained.

## Reporting a vulnerability

Please report security problems privately, not in a public issue. Use GitHub's private reporting: the repository's **Security** tab, then **Report a vulnerability**.

A useful report includes:

- the binCFI commit or version;
- the program or library involved, and the distribution and glibc version;
- what the attacker controls, and the steps or a program that shows the problem.

Reports are handled on a best-effort basis.

## What to report

- A control transfer that the BinCFI policy forbids but a rewritten program allows. An example is an indirect call or jump that reaches an address outside its table.
- A new way to turn binCFI's checks off or go around them: one not listed among the known gaps below.
- A way for another user to make your protected programs load code of their choosing, for example through the store or the loader.
- A way to gain root through `bincfi install-loader` or its apt hook (`--apt-hook`), which apt runs as root.

## Known limits (no report needed)

- **The self-protection gaps** listed in [docs/syscalls.md](docs/syscalls.md) §9, together with its residual risks. Fixes are planned for milestone M7.
- **Attacks that stay within the policy.** BinCFI is coarse-grained by design, as described in the paper: an indirect call or jump may reach any target in its table, and a return any target in the RET table where the shadow stack does not track the frame (docs/usage.md §9).
- **Children binCFI cannot protect**, and the other deliberate limits in [docs/syscalls.md](docs/syscalls.md) §8.
- **Unprotected modules and generated code in `warn` mode.** `warn` lets them run by design; the guarantees hold in `deny` mode.
