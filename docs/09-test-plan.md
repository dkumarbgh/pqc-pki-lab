# Test plan and results matrix

Personal lab project. One laptop (Windows 10, WSL2 Ubuntu 26.04, OpenSSL 3.5.5, OpenJDK 25) plus CI on ubuntu:26.04. Every row was run by hand first (results in the step docs) and is now automated in the script named in the step heading, except where marked "manual".

Labels: **Pos** = should work, **Neg** = should fail in a specific way, **Interop** = different TLS stack or vendor.

## Scope and approach

| Area | What is tested | Out of scope |
|---|---|---|
| Algorithms | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205) present in OpenSSL 3.5 | performance benchmarking |
| Key exchange | hybrid X25519MLKEM768 vs X25519, sizes, HelloRetryRequest, no-shared-group | SecP256r1MLKEM768 in TLS (listed, not handshake-tested) |
| PKI | 3-tier ML-DSA-65 PKI, chain building, X.509 constraints, mTLS | CRL/OCSP, HSMs, a real CA product |
| Migration patterns | dual cert (ML-DSA + RSA on one server), composite cert (RFC 10073) | load balancers, CDNs, browsers |
| Negative | hostname, expiry, unknown CA, EKU, pathlen, protocol and algorithm mismatch | fuzzing, malformed DER beyond one-bit tamper |
| Interop | OpenSSL vs Java 25 (JSSE), OpenSSL vs Cloudflare/Google | JDK 27, Go, BoringSSL clients, Windows Schannel |
| Inventory | file and endpoint scan, labels, CI gate | network discovery, keystores, SSH, code signing |

## Matrix

### Step 1: environment (`verify-openssl.sh`)
| ID | Type | Test | Expected | Result |
|---|---|---|---|---|
| 1.1 | Pos | `openssl version` ≥ 3.5 | 3.5.x | 3.5.5 ✔ |
| 1.2 | Pos | ML-KEM-512/768/1024, X25519MLKEM768, SecP256r1MLKEM768 listed | all present | ✔ |
| 1.3 | Pos | ML-DSA-44/65/87, SLH-DSA variants listed | all present | ✔ |

### Step 2: hybrid key exchange (`hybrid-kex.sh`)
| ID | Type | Test | Expected | Result |
|---|---|---|---|---|
| 2.1 | Pos | client offers X25519MLKEM768 | group X25519MLKEM768 | ✔ |
| 2.2 | Pos | client offers X25519 | group X25519 | ✔ |
| 2.3 | Neg | client offers only secp256r1 | alert 40, no fallback | ✔ |
| 2.4 | Measure | ClientHello / ServerHello size | +~1.2 KB each way | 294→1,470 B / 122→1,210 B ✔ |

### Step 3: ML-DSA PKI and mTLS (`ml-dsa-pki.sh`)
| ID | Type | Test | Expected | Result |
|---|---|---|---|---|
| 3.1 | Pos | root, intermediate, server, client all ML-DSA-65 | sig ML-DSA-65 | ✔ |
| 3.2 | Pos | server and client chain verify | OK | ✔ |
| 3.3 | Neg | verify without intermediate | error 20 | ✔ |
| 3.4 | Pos | TLS 1.3, ML-DSA cert + X25519MLKEM768 | `mldsa65`, verified | ✔ |
| 3.5 | Pos | mTLS with ML-DSA client cert | server verifies client chain | ✔ |
| 3.6 | Neg | mTLS, no client cert | alert 116 certificate_required | ✔ |

### Step 4: dual certificate (`dual-cert.sh`)
| ID | Type | Test | Expected | Result |
|---|---|---|---|---|
| 4.1 | Pos | PQC-capable client | ML-DSA chain | ✔ |
| 4.2 | Pos | classical-only client (RSA sigalgs) | RSA chain | ✔ |
| 4.3 | Pos | client lists RSA before ML-DSA | RSA (client order wins) | ✔ |
| 4.4 | Neg | client offers only ECDSA | alert 40 | ✔ |
| 4.5 | Neg | PQC-capable client trusting only RSA root | gets ML-DSA chain, error 20, no RSA retry | ✔ |

### Step 5: composite certificate (`composite.sh`, CI job `composite`)
| ID | Type | Test | Expected | Result |
|---|---|---|---|---|
| 5.1 | Pos | composite chain verifies with provider | OK | ✔ |
| 5.2 | Pos | OID 1.3.6.1.5.5.7.6.41 in cert | 3 times | ✔ |
| 5.3 | Neg | RSA half tampered | signature failure | ✔ |
| 5.4 | Neg | ML-DSA half tampered | signature failure | ✔ |
| 5.5 | Neg | stock OpenSSL verify | fails (cannot decode key) | ✔ error 20 |
| 5.6 | Pos | TLS 1.3, both peers with provider | `mldsa65_rsa3072_pss`, verified | ✔ |
| 5.7 | Neg | TLS, client without provider | alert 40, no fallback | ✔ |

### Step 6: negative and interop (`negative-interop.sh`)
| ID | Type | Test | Expected | Result |
|---|---|---|---|---|
| A1 | Neg | wrong hostname (verify and TLS) | error 62 | ✔ |
| A2 | Pos | IP SAN 127.0.0.1 | OK | ✔ |
| A3 | Neg | expired cert (verify and TLS) | error 10 | ✔ |
| A3-soft | Neg | expired cert, client without `-verify_return_error` | connects anyway (client config bug) | ✔ manual |
| A4 | Neg | self-signed, unknown CA | error 18 | ✔ |
| A5 | Neg | clientAuth cert used as server | error 26 | ✔ |
| A6 | Neg | sub-CA under pathlen:0 | error 25 at depth 2 | ✔ |
| B1 | Neg | TLS 1.2 client vs dual-cert server | TLS 1.2, RSA chain, X25519 | ✔ |
| B2 | Neg | TLS 1.2 client vs ML-DSA-only server | alert 40, `no shared cipher` | ✔ |
| B3 | Pos | wrong key-share guess | HelloRetryRequest, 2 ClientHellos | ✔ |
| C0 | Interop | keytool imports ML-DSA root (JDK 25) | imported | ✔ |
| C1 | Interop | Java vs dual-cert server | RSA chain, TLS 1.3 | ✔ |
| C2 | Interop | Java vs ML-DSA-only server | handshake_failure | ✔ |
| C3 | Interop | Java vs hybrid-group-only server | handshake_failure | ✔ (sigalg reason, see doc 06) |
| D1-D2 | Interop | OpenSSL vs Cloudflare, Google | X25519MLKEM768, classical ECDSA cert | ✔ manual (`NET=1`) |
| D3 | Interop | Java vs Cloudflare | TLS 1.3, classical | ✔ manual |

### Step 7: inventory (`pqc-inventory.py`, manual on the laptop)
| ID | Type | Test | Expected | Result |
|---|---|---|---|---|
| 7.1 | Pos | label ML-DSA / composite / RSA / EC certs | PQC / HYBRID / CLASSICAL | ✔ |
| 7.2 | Pos | read composite certs without the provider | HYBRID | ✔ |
| 7.3 | Pos | expired and expiring certs flagged | EXPIRED / expires in Nd | ✔ |
| 7.4 | Pos | duplicate certs collapsed by fingerprint | "same cert in N files" | ✔ |
| 7.5 | Pos | PQ and legacy probes of lab servers and public sites | groups and labels as expected | ✔ 27 rows |
| 7.6 | Pos | `--fail-on CLASSICAL` | exit 3 | ✔ |

### Step 8: CI gate (`inventory-gate.sh`)
| ID | Type | Test | Expected | Result |
|---|---|---|---|---|
| 8.1 | Pos | full-PQ estate under "PQC only" policy | exit 0 | ✔ |
| 8.2 | Neg | PQ-KEX endpoint (ECDSA cert) | exit 3 | ✔ |
| 8.3 | Neg | classical endpoint | exit 3 | ✔ |
| 8.4 | Pos | lint: shellcheck, py_compile | clean | ✔ |

## Entry and exit criteria (how I'd run this for a real migration)

- **Entry:** inventory exists and is current; test PKI mirrors production profiles (EKU, SAN, pathlen, validity); client population known (versions of OpenSSL, Java, browsers, appliances).
- **Exit per rollout stage:** all Pos rows pass on every client class in scope; every Neg row fails with the *specific* expected error, not just "fails"; legacy-client probe shows no unintended lockout; inventory gate green for the stage's policy.
