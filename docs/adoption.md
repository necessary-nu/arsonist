# Arsonist planning baseline

The nplan adoption records existing Linux behavior under the `ars` namespace
and `main` implementation. The planning changes add specifications and
annotations. The adoption also includes the existing OpenBao change to use
the platform certificate verifier, as requested by the operator.
The baseline has 76 rules, 11 implementing leaves
under four containers, and six architectural elements.

All 76 rules have implementation evidence. Forty-two have relevant test
annotations; these links identify assertions, not exhaustive verification.
The maintenance adoption gates passed with 100% implementation coverage and
11.67 rules per thousand lines across 6,511 counted lines.

Validation passed: formatting, Clippy with warnings denied, all 52 Rust
workspace tests, specification validation, plan lint, reconciliation audit,
and whitespace checks. The independent review compared contracts and test
claims against source. The QEMU guest and OpenBao end-to-end harnesses were
inspected and linked where they assert behavior, but were not executed as
part of adoption. All adoption completeness gates passed. The operator
approved a `tests-missing` exception for final delivery of the existing Linux
baseline: 34 contracts have no test annotation. This records the existing
verification gaps without claiming new test coverage or weakening future
Crabapple verification requirements.

## Verification gaps

The major gaps are registry authentication and transfer integrity, atomic
image publication and retention, actual firewall packet behavior, host
installation and service reconciliation, and slot cache/retry/drain cleanup.
OpenBao lease refresh and response validation also lack direct unit tests.
Current graceful shutdown and failure cleanup must not be inferred from
rendered configuration or from the presence of a test annotation alone.

The Linux supervisor's normal cleanup path is specified as implemented;
cleanup on every exceptional path is not a baseline guarantee. Concurrent
initial SSH key lookups can replace the cached identity across a rotation.
Those constraints remain visible in the specifications.

## Ownership and reuse

Arsonist owns provisioning, image compatibility policy, pools, job lifecycle,
network policy and credentials. Registry transport, immutable generation
publication, configuration concepts, signing and slot supervision supply
the basis for another backend. Their current platform assumptions still
need adapters: macOS cannot directly use Linux PID 1, EROFS, TAP/nftables,
systemd, the jailer, or Linux's initramfs delivery mechanism.

Crabapple is the proposed Apple VM executor within that architecture.
Future rules are separate from this baseline and are not implemented by
the Linux annotations. Its confinement, cross-job isolation and teardown
requirements require real macOS VM tests. Test annotations must point to
those assertions; simulated tests and skipped hardware checks are
insufficient evidence.

The preexisting OpenBao platform-trust changes and their dependency lock
changes are included with the operator's authorization. Their four files
were preserved byte for byte. OpenBao contracts use sidecar annotations so
their implementation evidence does not require editing that work. The
platform-verifier configuration was checked against the source; the existing
suite does not exercise a private-CA TLS server.
