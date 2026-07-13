# LTV-JWS Hackathon

## Overview

LTV-JWS is an experimental extension to JSON Web Signature (JWS) for long-term validation.

The goal is to add signing-certificate information, trusted timestamps, validation material, archive timestamps, and integrity-protected external references while retaining the basic JWS data model.

This project is based on the Internet-Draft:

**draft-miyachi-ltv-jws**

The purpose of this hackathon work is not to create production software. The goals are to:

* test the proposed LTV-JWS data structures;
* verify the proposed validation procedures;
* confirm that tampering is detected correctly;
* identify unclear or incomplete parts of the specification;
* discuss interoperability with other implementations.

## Current implementation

The experimental Java implementation currently supports:

* JWS signature verification;
* LTV-JWS SIG-B verification;
* LTV-JWS SIG-T verification;
* integrity verification of external `refs` entries;
* verification of RFC 3161 timestamp tokens;
* simplified certificate-path validation using local trust anchors;
* CRL retrieval in online mode;
* verification of referenced JWS files with `type: "jws"`.

The following features are not currently implemented:

* signature creation;
* SIG-LTV validation-information updates;
* SIG-LTA archive-timestamp processing;
* complete OCSP processing;
* production PKI-profile validation.

See `README.md` for implementation details and command-line options.

## Repository layout

```text
draft-miyachi-ltv-jws/
├─ examples/
│  ├─ sig-b.json
│  ├─ sig-t.json
│  ├─ sig-chained.json
│  ├─ test1.txt
│  └─ test2.json
└─ implementation/
   ├─ HACKATHON.md
   ├─ README.md
   ├─ timestamp-sample.txt
   ├─ bin/
   ├─ lib/
   └─ src/
```

## Quick start

A Java runtime is required.

Clone the repository:

```shell
git clone https://github.com/miyachi/draft-miyachi-ltv-jws.git
cd draft-miyachi-ltv-jws/implementation
```

### Windows

Run all example tests:

```bat
cd bin
call ExampleTest.bat -offline
cd ..
```

Run individual examples from the `implementation` directory:

```bat
bin\LtvJwsTool.bat verify ..\examples\sig-b.json -offline
bin\LtvJwsTool.bat verify ..\examples\sig-t.json -offline
bin\LtvJwsTool.bat verify ..\examples\sig-chained.json -offline
```

### Linux or Unix

Run all example tests:

```shell
cd bin
make test TEST_OPTS=-offline
cd ..
```

Run individual examples from the `implementation` directory:

```shell
bin/LtvJwsTool.sh verify ../examples/sig-b.json -offline
bin/LtvJwsTool.sh verify ../examples/sig-t.json -offline
bin/LtvJwsTool.sh verify ../examples/sig-chained.json -offline
```

A successful verification ends with:

```text
==> Verification result: VALID
```

The `-offline` option skips online CRL retrieval. JWS signature, timestamp, reference-integrity, and certificate-path validation are still performed.

## Inspecting the decoded JWS objects

The optional `-json` option displays the decoded JWS JSON objects.

This is useful for examining the protected header, payload, unprotected header, external references, and timestamp information before performing the experiments.

### Windows

```bat
bin\LtvJwsTool.bat verify ..\examples\sig-t.json -offline -json
```

### Linux or Unix

```shell
bin/LtvJwsTool.sh verify ../examples/sig-t.json -offline -json
```

The option does not change the verification procedure or result. It only displays additional decoded JSON information.

Participants may use `-json` when they want to understand which parts of the LTV-JWS object are signed and which parts can be updated without changing the JWS signature.

## Suggested hackathon experiments

Before modifying files, make a working copy of the examples.

### Windows

```bat
xcopy /E /I ..\examples ..\hackathon-work
```

### Linux or Unix

```shell
cp -R ../examples ../hackathon-work
```

The following experiments should be performed on the copied files.

## Experiment 1: Baseline verification

Make sure the following files are available in the same example directory:

* `sig-b.json`
* `sig-t.json`
* `sig-chained.json`
* `test1.txt`
* `test2.json`

The JWS examples refer to `test1.txt`, `test2.json`, or another JWS through their `refs` entries. Do not rename, move, or modify these files before performing the baseline verification.

Verify the following JWS examples:

* `sig-b.json`
* `sig-t.json`
* `sig-chained.json`

### Windows

```bat
bin\LtvJwsTool.bat verify ..\hackathon-work\sig-b.json -offline -json
bin\LtvJwsTool.bat verify ..\hackathon-work\sig-t.json -offline -json
bin\LtvJwsTool.bat verify ..\hackathon-work\sig-chained.json -offline -json
```

### Linux or Unix

```shell
bin/LtvJwsTool.sh verify ../hackathon-work/sig-b.json -offline -json
bin/LtvJwsTool.sh verify ../hackathon-work/sig-t.json -offline -json
bin/LtvJwsTool.sh verify ../hackathon-work/sig-chained.json -offline -json
```

Expected result for each example:

```text
VALID
```

Please report any differences between operating systems, Java versions, or independent implementations.

## Experiment 2: Modify referenced content

Perform each test separately, starting with an unmodified copy of the example files.

### Test 2-1: Modify `test1.txt`

Open the copied `test1.txt` and add, remove, or change one character.

Verify the copied `sig-b.json` again.

### Windows

```bat
bin\LtvJwsTool.bat verify ..\hackathon-work\sig-b.json -offline -json
```

### Linux or Unix

```shell
bin/LtvJwsTool.sh verify ../hackathon-work/sig-b.json -offline -json
```

Expected result:

* the JWS signature remains valid because the JWS object itself has not been modified;
* verification of the corresponding `refs` entry fails;
* the overall verification result is not `VALID`.

Restore `test1.txt` to its original contents before continuing.

### Test 2-2: Modify `test2.json`

Open the copied `test2.json` and add, remove, or change one character.

Verify the copied `sig-b.json` again.

### Windows

```bat
bin\LtvJwsTool.bat verify ..\hackathon-work\sig-b.json -offline -json
```

### Linux or Unix

```shell
bin/LtvJwsTool.sh verify ../hackathon-work/sig-b.json -offline -json
```

Expected result:

* the JWS signature remains valid because the JWS object itself has not been modified;
* verification of the corresponding `refs` entry fails;
* the overall verification result is not `VALID`.

Restore `test2.json` to its original contents after the test.

The same tests may also be performed with `sig-t.json`, which references both `test1.txt` and `test2.json`.

This experiment confirms that LTV-JWS can detect modification of content stored outside the JWS object.

## Experiment 3: Modify the JWS signature

Make a copy of `sig-b.json`.

Change one Base64url character in the value of the JSON `signature` member.

Verify the modified `sig-b.json`.

### Windows

```bat
bin\LtvJwsTool.bat verify ..\hackathon-work\sig-b.json -offline -json
```

### Linux or Unix

```shell
bin/LtvJwsTool.sh verify ../hackathon-work/sig-b.json -offline -json
```

Expected result:

* JWS signature verification must fail;
* later validation steps should not cause the document to be accepted;
* the overall result must not be `VALID`.

Please note whether the reported error clearly identifies the JWS signature failure.

## Experiment 4: Modify the signed payload

Make another copy of `sig-b.json`.

Change one Base64url character in the `payload` member without updating the signature.

Verify the modified `sig-b.json`.

### Windows

```bat
bin\LtvJwsTool.bat verify ..\hackathon-work\sig-b.json -offline -json
```

### Linux or Unix

```shell
bin/LtvJwsTool.sh verify ../hackathon-work/sig-b.json -offline -json
```

Expected result:

* JWS signature verification must fail;
* the overall result must not be `VALID`.

This experiment confirms that the LTV-related payload is protected by the JWS signature.

## Experiment 5: Replace the timestamp

The file `timestamp-sample.txt` in the `implementation` directory contains a complete JSON member with a valid timestamp generated for different signed data:

```json
"timestamp": "..."
```

Make a copy of `sig-t.json`.

Find the `"timestamp": ...` member in the unprotected LTV header and replace the entire member with the contents of `timestamp-sample.txt`.

Do not modify the `protected`, `payload`, `signature`, or any other part of the JWS.

Verify the modified `sig-t.json`.

### Windows

```bat
bin\LtvJwsTool.bat verify ..\hackathon-work\sig-t.json -offline -json
```

### Linux or Unix

```shell
bin/LtvJwsTool.sh verify ../hackathon-work/sig-t.json -offline -json
```

Expected result:

* the JWS signature remains valid because the signed parts of the JWS have not been modified;
* the replacement timestamp token is correctly parsed;
* the timestamp token signature remains valid;
* timestamp validation fails because its message imprint does not match the JWS signature value;
* the overall verification result is not `VALID`.

This experiment confirms that a valid timestamp token generated for different signed data cannot be reused with another JWS.

## Experiment 6: Verify a referenced JWS

The chained example references another JWS (`sig-b.json`) using a `refs` entry with:

```json
"type": "jws"
```

### Test 6-1: Change only the JSON formatting

Make a copy of the example files.

Add or remove whitespace, indentation, or line breaks in the referenced `sig-b.json` without changing any JSON member name or value.

This changes the byte representation of the file, but does not change the referenced JWS object.

Verify `sig-chained.json` again.

### Windows

```bat
bin\LtvJwsTool.bat verify ..\hackathon-work\sig-chained.json -offline -json
```

### Linux or Unix

```shell
bin/LtvJwsTool.sh verify ../hackathon-work/sig-chained.json -offline -json
```

Expected result:

* the referenced `sig-b.json` is parsed and processed as a JWS;
* differences in whitespace, indentation, or line breaks do not affect verification;
* the referenced JWS remains valid;
* the overall verification result remains `VALID`.

This confirms that a reference with `type: "jws"` identifies the JWS object rather than the exact byte representation of its JSON file.

### Test 6-2: Modify the referenced JWS content

Restore the original `sig-b.json`.

Change an actual JSON member value in `sig-b.json`, such as one Base64url character in its `signature` or `payload` member.

Verify `sig-chained.json` again.

### Windows

```bat
bin\LtvJwsTool.bat verify ..\hackathon-work\sig-chained.json -offline -json
```

### Linux or Unix

```shell
bin/LtvJwsTool.sh verify ../hackathon-work/sig-chained.json -offline -json
```

Expected result:

* the modification of the referenced JWS is detected;
* the modified referenced JWS is not accepted;
* the overall verification result is not `VALID`.

This experiment confirms that harmless JSON formatting changes are accepted, while changes to the referenced JWS content are detected.

## Optional interoperability experiment

Participants with another JWS implementation are invited to:

1. parse the LTV-JWS examples;
2. verify the ordinary JWS signature;
3. decode the protected and unprotected LTV information;
4. verify the external `refs` entries;
5. verify the RFC 3161 timestamp;
6. compare validation results with `LtvJwsTool`.

Please record:

* implementation name and version;
* supported LTV-JWS level;
* successful and failed validation steps;
* differences in interpretation;
* suggested specification changes.

## Questions for participants

Feedback on the following questions is particularly welcome:

1. Is the LTV-JWS structure understandable to a JWS implementer?
2. Is the distinction between protected, payload, and unprotected LTV information clear?
3. Is the timestamp input defined clearly enough for independent implementations?
4. Is the processing order clear?
5. Are failure conditions and error handling sufficiently defined?
6. Is the security model for external `refs` entries adequate?
7. Are chained JWS references useful and implementable?
8. Are additional media-type or URI restrictions required?
9. Can the structure support lightweight long-term validation without introducing unnecessary complexity?
10. Is there interest in continuing this work in the JOSE Working Group?

## Expected hackathon results

The expected outputs of the hackathon are:

* verification results for the supplied examples;
* results of the tampering experiments;
* interoperability observations;
* implementation issues;
* ambiguities found in the Internet-Draft;
* proposals for improving the specification;
* feedback on whether the work should continue.

## Reporting feedback

Please report implementation issues, interoperability results, and specification questions through the repository’s GitHub Issues page.

When creating an issue, please include:

```text
Implementation:
Operating system:
Java or runtime version:
Example tested:
Expected result:
Actual result:
Comments:
```

Informal comments and discussion during the hackathon are also welcome.

## Security notice

This is an experimental reference implementation.

It is not production software and must not be used as the sole basis for security-sensitive decisions. The included certificates and trust anchors are for demonstration purposes only.

## Contact

**Naoto Miyachi — LangEdge**

* Author of `draft-miyachi-ltv-jws`
* Project Leader, ISO 14533-2, XAdES Profile
* Co-editor, ISO 14533-3, PAdES Profile
