# uuid-check

Explain any UUID offline (version, embedded time, name-based rebuild) and check that a list of UUIDv7 IDs is really in order, under RFC 9562.

[![Checks](https://github.com/bde-labs/uuid-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/uuid-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/uuid-check uuid-check list samples/v7-backstep.txt
pipx install git+https://github.com/bde-labs/uuid-check
python3 -B -m uuid_check list samples/v7-backstep.txt
```

```text
count: 4
error DUPLICATE: line 6 repeats line 2
warning OUT_OF_ORDER: line 5 sorts before line 3; the clock steps back 1 ms
warning OUT_OF_ORDER: line 6 sorts before line 5; the clock steps back 0 ms
note: UUIDs MUST NOT be used as security capabilities (RFC 9562 Section 8).
summary: 1 errors, 2 warnings, 0 infos
```

The file has a clock step back of 1 ms and the same UUID twice (in a different letter case), so it exits 1.

```sh
python3 -B -m uuid_check parse 017F22E2-79B0-7CC3-98C4-DC0C0C07398F
```

```text
uuid: 017f22e2-79b0-7cc3-98c4-dc0c0c07398f
variant: RFC 9562
version: 7
time: 2022-02-22T19:22:22.000Z

note: UUIDs MUST NOT be used as security capabilities (RFC 9562 Section 8).
summary: 0 errors, 0 warnings, 0 infos
```

## RFC 9562 errata applied

- Verified Erratum 8288: the 60-bit timestamp ends in 5236, not the 5623 printed in Section 6.1. `python3 -B -m uuid_check limits` prints:

  ```text
  v1_v6_end: 5236-03-31T21:21:00.6846975Z (RFC 9562 Section 6.1 prints 5623; Erratum 8288 corrects it to 5236)
  v7_end: 10889-08-02T05:31:50.655Z
  ```

- Verified Erratum 7929: the Appendix B.2 field table prints `custom_c` as `0b00, 0x38a375d0df1fbf6`, but the real top two bits are `01`. Rebuilding from the printed table gives `5c146b14-3c52-8afd-838a-375d0df1fbf6` instead of `5c146b14-3c52-8afd-938a-375d0df1fbf6`.
- Verified Erratum 7955: `time_high` holds the most significant 12 bits, not the least.
- Verified Erratum 7958: the NCS variant row covers 0 to 7, so the Nil UUID is NCS.

## What it checks

- `parse UUID...` explains variants, versions, timestamps, and v1/v6 conversions.
- `name --namespace NS --name TEXT [--version 3|5|8]` rebuilds name-based UUIDs. Namespaces are `dns`, `url`, `oid`, `x500`, or a UUID. The default version is 5.
- `limits` prints timestamp range limits.
- `list FILE` checks UUIDs in a UTF-8 file, skipping blank lines and lines beginning with `#`.

UUID text accepts canonical 8-4-4-4-12 hex, a `urn:uuid:` prefix, or braces. Hex and the URN prefix are case insensitive. Invalid character offsets are zero-based in the original text.

Findings and severities:

- Error: `TOO_LONG`, `BAD_BRACES`, `BAD_CHARACTER`, `BAD_LENGTH`, `DUPLICATE`, `EMPTY_LIST`.
- Warning: `UNKNOWN_VERSION`, `MAC_NODE`, `FUTURE_TIMESTAMP`, `MIXED_VERSIONS`, `OUT_OF_ORDER`.
- Info: `URN_FORM`, `BRACE_FORM`, `NIL`, `MAX`, `OTHER_VARIANT`, `DCE_NOT_DECODED`, `CUSTOM_V8`, `V1_TEXT_ORDER`.

`MAC_NODE` warns when the node multicast bit is zero and the node may be a real MAC address, as discussed in Sections 6.10 and 8. Supply `--now` as Unix seconds and optionally `--max-skew-seconds` (default 300) to flag future timestamps. The tool never reads the clock.

For lists of v6 or v7 values, raw UUID order must not decrease; a warning reports each step back. For v1 values, `V1_TEXT_ORDER` reports when text order differs from timestamp order (Section 6.11).

Exit codes are 0 for no errors, 1 for errors, and 2 for usage or input errors. `--strict` also makes warnings exit 1. `--json` prints a machine-readable report.

## Scope and non-goals

There is no UUID generation, clock or random read, UUIDv2 field decoding, GUID byte swapping, ULID or KSUID support, counter-method detection, or network access. UUIDs are not secrets or capabilities.

## Contributing

Issues, sample UUID lists, and pull requests are welcome. Run `bash check`.
