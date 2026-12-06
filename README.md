# totp-check

Check one-time 2FA codes, otpauth:// setup links and saved login attempts offline, against the RFC test values.

[![Checks](https://github.com/bde-labs/totp-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/totp-check/actions/workflows/checks.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/totp-check totp-check lint samples/wiki-example-1.uri
pipx install git+https://github.com/bde-labs/totp-check
python3 -B -m totp_check lint samples/wiki-example-1.uri
```

```text
uri: otpauth://totp/Example:alice?secret=<redacted:80 bits>&issuer=Example
warning: WEAK_SECRET: the secret is 80 bits; RFC 4226 R6 requires at least 128 bits
"samples/wiki-example-1.uri": PASS (0 errors, 1 warnings, 0 info)
```

This is the Key URI wiki's first example with its account name shortened; its secret is 80 bits, below the 128-bit minimum of RFC 4226 R6.

```text
$ python3 -B -m totp_check vectors
info: ERRATUM_2866: with the 20-byte seed printed in RFC 6238 Appendix B, 0 of 12 SHA256 and SHA512 values match; Appendix A uses 32- and 64-byte seeds
vectors: PASS (28 passed, 0 failed)

$ python3 -B -m totp_check verify --secret-file samples/rfc-sha1.b32 --digits 8 --attempts samples/attempts-replay.json
attempt 1: time 59: accepted at offset 0 (step 1)
attempt 2: time 60: rejected: replay (step 1 at offset -1 is not after the last accepted step)
attempt 3: time 95: accepted at offset -1 (step 2)
attempt 4: time 150: rejected: no match in the window
attempt 5: time 151: rejected: the code is not 8 digits
verify: FAIL (2 accepted, 3 rejected)
```

## Erratum 2866

RFC 6238 Appendix B says one 20-byte seed is used for all three hashes, but the SHA256 and SHA512 rows need the 32-byte and 64-byte seeds of Appendix A. With the 20-byte seed, 0 of 12 match. Erratum 2866 has status Verified.

## What it checks

- `vectors` recomputes the RFC 4226 and RFC 6238 test values.
- `lint` checks one Key URI and reports findings.
- `code` computes an HOTP code for an explicit counter or a TOTP code for an explicit time.
- `verify` checks one TOTP attempt or replays an ordered JSON array of attempts.

The `lint` finding codes are:

- Errors: `BAD_URI`, `BAD_QUERY`, `BAD_LABEL`, `BAD_SCHEME`, `BAD_TYPE`, `DUPLICATE_PARAMETER`, `LABEL_COLONS`, `MISSING_ACCOUNT`, `MISSING_SECRET`, `BAD_SECRET`, `BAD_ALGORITHM`, `BAD_DIGITS`, `BAD_COUNTER`, `MISSING_COUNTER`, `BAD_PERIOD`.
- Warnings: `WEAK_SECRET`, `SECRET_PADDING`, `NO_ISSUER`, `ISSUER_MISMATCH`, `UNUSED_PARAMETER`.
- Info: `UNKNOWN_PARAMETER`, `MAY_BE_IGNORED`.

Base32 must use the uppercase alphabet and canonical zero trailing bits. Padding may be omitted or must be the exact count needed; `lint` warns when it is present. The Key URI wiki permits 6 or 8 digits for `lint`; `code` and `verify` accept 6 through 8.

The default verification window checks the current step and one step back. A window wider than one step in either direction produces `WIDE_WINDOW`, following RFC 6238 Section 5.2. A code for any step at or below the last accepted step is a replay, even if that step's code was never accepted.

Exit status is 0 for success, 1 for failed checks or rejected attempts, and 2 for usage or input errors. Each command supports `--json` for a structured report.

## Secrets

Supply secrets only through `--secret-file` or `--secret-env`, never directly on the command line. Output never prints a secret; `lint` redacts it as `<redacted:N bits>` when valid. Use only test secrets in bug reports.

## Scope and non-goals

There are no QR codes, clock reads, HOTP resynchronisation or HOTP verification, `otpauth-migration://` support, or network access. The tool makes no claim about which authenticator app accepts a particular URI.

## Contributing

Issues, sample URIs and attempt files with test secrets, and pull requests are welcome. Run `bash check` before submitting changes.
