# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security report.

- **Email:** security@rakomi.com
- Contact details, the encryption key and the policy that governs reports are published at
  <https://rakomi.com/.well-known/security.txt> and <https://rakomi.com/security>.

## Scope

**In scope:** the `github.com/rakomidev/rakomi-go` module in this repository: its source and its released versions.

**Out of scope:** the Rakomi service itself (report it through the same channels; it is covered by the
policy linked above), and the Go standard library, the only code this module depends on; report that to the Go
security team.

## Supported versions

While the module is on the `0.x` line, only the latest `0.x` release receives fixes. There is no dated
support window before `1.0`.

## Published versions cannot be deleted

The Go module proxy keeps every published version. A defect in a published version is therefore corrected by
publishing a fixed, higher version whose `go.mod` *retracts* the affected one, and by disclosing the issue through
the channels above. The `go` command warns about a retracted version and no longer selects it as the latest.

## Manufacturer

**Legal entity:** CRE8EVE Sp. z o.o.
**Registered address:** Tulipanowa 4, 72-003 Dobra, Poland (EU)
**Security contact:** security@rakomi.com
