# LTV-JWS Experimental Reference Implementation

This directory contains an experimental Java reference implementation for the
LTV-JWS Internet-Draft.

It is intended for interoperability discussion and demonstration, including the
IETF Hackathon. It is **not production software** and must not be used as the
sole basis for security-sensitive decisions.

The Internet-Draft source and a specification overview are available in the
repository root.

## Specification

The LTV-JWS specification is available as an Internet-Draft:

[draft-miyachi-ltv-jws](https://datatracker.ietf.org/doc/draft-miyachi-ltv-jws/)

## What the implementation demonstrates

The verifier currently demonstrates:

- JWS signature verification.
- LTV-JWS SIG-B and SIG-T verification.
- Integrity verification of external `refs` entries.
- Verification of an RFC 3161 timestamp token and its message imprint.
- Simplified certificate-path verification using locally supplied trust anchors.
- Certificate-status checking through CRL retrieval (OCSP is not currently supported).
- Verification of directly referenced JWS files (`type: "jws"`).

Relative reference URIs are resolved against the directory containing the JWS
file that declares them.

## Directory layout

```text
../examples/                    Example LTV-JWS files and referenced content
src/                            LTV-JWS library source and library build files
  org/ossal/LtvJws/
  Make.bat
  Makefile
bin/                            Command-line verifier and launcher scripts
  LtvJwsTool.java
  LtvJwsTool.bat
  LtvJwsTool.sh
  ExampleTest.bat
  Make.bat
  Makefile
  trusts/                       Demo trust anchors used by the command-line tool
lib/                            Generated library JAR and Jackson dependencies
```

## Prerequisites

- A Java runtime compatible with the included class files.
- A JDK is required only to rebuild the implementation from source.
- The following Jackson JARs are included in `lib/`:

```text
jackson-core-2.21.0.jar
jackson-annotations-2.21.jar
jackson-databind-2.21.0.jar
```

The library build creates:

```text
lib/ossal-ltvjws-1.0.jar
```

## Run the example tests

Run the following commands from this directory (`implementation/`).

### Windows

```bat
cd bin
call ExampleTest.bat
call ExampleTest.bat -offline
```

### Linux / Unix

```sh
cd bin
make test
make test TEST_OPTS=-offline
```

The test set verifies these examples:

- `sig-b.json` — SIG-B
- `sig-t.json` — SIG-T with an RFC 3161 timestamp
- `sig-chained.json` — a JWS that directly references another JWS

## Example output

A successful SIG-T verification reports the JWS signature, referenced files,
timestamp, signing certificate, and TSA certificate as valid.

```text
LtvJwsTool (LtvJws:V1.0.R1)

Log[Sign.JWS verify] OK: JWS signature verification OK
  * the signed file has not been tampered with
Log[Sign.refs verify] OK: refs verification OK
  * all referenced files have not been tampered with
Log[Sign.Timestamp verify] OK: Timestamp verification OK
  * trusted time = 2026-05-18T02:12:01Z
Log[Sign.Sign Cert PKI verify] OK: Signing Certificate OK
  * the signer is trusted
Log[Sign.TSA Cert PKI verify] OK: TSA Certificate OK
  * the time-stamping authority is trusted
==> Verification result: VALID
```

## Command-line usage

```text
LtvJwsTool verify <file.ltvjws.json> [-offline] [-info] [-json] [-file]
```

| Option | Description |
| --- | --- |
| `-offline` | Skip online CRL retrieval. Certificate-path validation is still performed. |
| `-info` | Show additional verification information. |
| `-json` | Show decoded JWS JSON objects. |
| `-file` | Write decoded JWS JSON objects and PKI information, including certificates, CRLs, and timestamp data, to files. |

Examples below are run from this directory (`implementation/`):

### Windows

```bat
bin\LtvJwsTool.bat verify ..\examples\sig-b.json
bin\LtvJwsTool.bat verify ..\examples\sig-t.json -offline
bin\LtvJwsTool.bat verify ..\examples\sig-t.json -offline -info
```

### Linux / Unix

```sh
bin/LtvJwsTool.sh verify ../examples/sig-b.json
bin/LtvJwsTool.sh verify ../examples/sig-t.json -offline
bin/LtvJwsTool.sh verify ../examples/sig-t.json -offline -info
```

## Trust anchors

`LtvJwsTool` loads every `.cer` file in `bin/trusts/` as a trust anchor. The
certificates provided with this repository are demonstration trust anchors for
the included examples. Replace them with an appropriate trust configuration for
any other use.

## Rebuild from Source

Run the following commands from this directory (`implementation/`). Build the
library first, then the command-line tool.

### Windows

```bat
cd src
call Make.bat

cd ..\bin
call Make.bat
```

### Linux / Unix

```sh
cd src
make

cd ../bin
make
```

## Verification scope and limitations

The PKI processing is deliberately simplified for an experimental reference
implementation.

- Online mode can retrieve CRLs. `-offline` disables that retrieval only; it
  does not disable JWS, timestamp, or certificate-path verification.
- Signature creation is not supported by `LtvJwsTool`.
- Validation-information update and archive-timestamp support are not yet
  implemented.
- Complete OCSP processing, complete processing of embedded validation
  material, certificate-policy processing, and production PKI-profile validation
  are outside the current scope.

### Important transport warning

For experimental interoperability purposes, the HTTP helper used for validation
material retrieval disables HTTPS server-certificate and hostname verification
for that connection. Downloaded validation material must therefore be verified
cryptographically before use. Do not use this helper to send credentials or as
a general-purpose production HTTP client.

## Feedback and issues

Please report implementation issues, interoperability results, and
specification questions through the GitHub Issues page:

https://github.com/miyachi/draft-miyachi-ltv-jws/issues

## License

The source files are licensed under the Mozilla Public License, version 2.0
(MPL-2.0). Include a copy of the MPL 2.0 as `LICENSE` when publishing this
repository.

## Status

This is an experimental reference implementation. The supported behavior and
examples may change with subsequent revisions of the LTV-JWS Internet-Draft.
