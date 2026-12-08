# Contributing to quota-balancer

Thanks for helping. The organization-wide guide is
[pasekahq/.github CONTRIBUTING](https://github.com/pasekahq/.github/blob/main/CONTRIBUTING.md);
this file adds what is specific to `qb`.

## Before you start
- Bugs and feature ideas: open an issue first. Changes to the wire API or the threat model need an
  ADR in `docs/adr/` before code.
- Security issues: never in public issues, see [SECURITY.md](SECURITY.md).

## Checks
```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check advisories bans licenses sources
```
CI also runs `msrv`, `gitleaks`, size/RSS `budgets` and `systemd-units`. A change under `.github/`
also runs `workflow-lint`: zizmor (findings go to code scanning) and actionlint (errors fail the
check). `main` is protected: every change lands through a pull request with green CI.
Link the issue in the PR description with `Fixes #N` so it closes on merge.

## License
`qb` is licensed under [AGPL-3.0-only](LICENSE). Contributions are accepted under the project's license
(AGPL-3.0-only); there is no CLA and no sign-off is required.
