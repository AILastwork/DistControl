# Windows profile policy pilot

The Windows x64 Release build, multi-user installer checks, and
`tests/WindowsScenarios.ps1` passed against the source based on `7d04e69`.
The transport test verified rejection of an untrusted loopback TLS certificate
before HTTP data was sent.

## Two-profile MSI upgrade

Both profiles were installed using MSI 0.9.2, then upgraded one at a time to
0.9.3. The packages used an isolated loopback server and synthetic token rules.

- Both upgrades returned exit code 0.
- Upgrading the first profile retained only its own rule. The second profile's
  policy file was unchanged byte for byte.
- After upgrading the second profile, both policy files contained only their
  respective owner's rule.
- The first agent acknowledged a newly issued rule, then acknowledged an
  explicit empty policy after revocation. The second profile retained its rule.

The production server was not changed. Physical USB and VPN were not exercised
in this pilot. The registrations on the test server had owner SIDs; migration of
existing server registrations without a SID remains unverified.
