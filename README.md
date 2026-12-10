# PQC PKI Lab

[![pqc-lab](https://github.com/dkumarbgh/pqc-pki-lab/actions/workflows/lab.yml/badge.svg)](https://github.com/dkumarbgh/pqc-pki-lab/actions/workflows/lab.yml)

A hands-on, reproducible lab for **post-quantum TLS and PKI** with OpenSSL 3.5: hybrid ML-KEM key exchange, an ML-DSA certificate hierarchy with mutual TLS, dual-certificate and composite-certificate migration patterns, negative and interop tests, a crypto inventory script, and a CI gate.

> **Scope and honesty note.** This is a personal lab project, built and run by me on one laptop and in GitHub Actions. All keys are throwaway, all servers are `localhost` (plus read-only handshakes with two public sites). Nothing here is production-grade or has been used in production. The composite-certificate step relies on an experimental third-party provider.

## Results at a glance

| Step | What I built and tested | Headline result |
|---|---|---|
| [1 Setup](docs/01-setup.md) | WSL2 Ubuntu 26.04, OpenSSL 3.5.5 | ML-KEM, ML-DSA, SLH-DSA all native in the default provider, no plugins |
| [2 Hybrid KEX](docs/02-hybrid-kex.md) | TLS 1.3 with X25519MLKEM768 vs X25519 | ClientHello 294 → 1,470 B, ServerHello 122 → 1,210 B; no-shared-group refused (alert 40) |
| [3 ML-DSA PKI](docs/03-ml-dsa-pki.md) | root → intermediate → server/client, all ML-DSA-65; mTLS | server cert 5,588 B (vs ~1.1 KB RSA); PQ auth + PQ key exchange in one handshake |
| [4 Dual cert](docs/04-dual-cert.md) | one server, ML-DSA-65 chain + RSA-3072 chain | client's `signature_algorithms` picks the chain; a PQC-capable client without the PQ root fails, **no RSA fallback** |
| [5 Composite](docs/05-composite.md) | RFC 10073 ML-DSA-65 + RSA-3072 composite chain, TLS 1.3 | 6,373 B leaf; tampering either half fails verify; clients without the provider get alert 40 |
| [6 Negative / interop](docs/06-negative-interop.md) | wrong SAN, expiry, unknown CA, EKU, pathlen, TLS 1.2, HRR, Java 25, Cloudflare/Google | X.509 error codes unchanged by PQC; ML-DSA needs TLS 1.3; Java 25 reads ML-DSA certs but cannot use them in TLS |
| [7 Inventory](docs/07-inventory.md) | `pqc-inventory.py`: certs + endpoints → algorithm, size, expiry, group, label | 27 rows across lab and public hosts; three migration states seen in the wild |
| [8 CI](docs/08-ci.md) | GitHub Actions on ubuntu:26.04 + inventory gate | every step re-runs on each push; gate passes a PQ estate, fails PQ-KEX-only and classical |
| [Test plan](docs/09-test-plan.md) | matrix of about 50 checks with IDs | all pass on OpenSSL 3.5.5 |

## Quick start

On Ubuntu 26.04 (native or WSL2), which ships OpenSSL 3.5:

```
sudo apt install -y openssl ca-certificates python3 openjdk-25-jdk-headless
bash scripts/run-all.sh
```

Or with Docker:

```
docker build -t pqc-pki-lab .
docker run --rm pqc-pki-lab
```

`run-all.sh` runs every step and prints a PASS/FAIL summary. Step 5 runs only if `OPENSSL_MODULES` points at a built [hybrid-provider](https://github.com/baentsch/hybrid-provider) (see [docs/05-composite.md](docs/05-composite.md) for the build). Each step doc also lists the individual commands I typed by hand, with what each output means.

## Repository layout

```
.github/workflows/lab.yml   CI: lint, lab (steps 1-4, 6, gate), composite (step 5)
Dockerfile                  ubuntu:26.04 + OpenSSL 3.5 + Python 3 + JDK 25
configs/                    X.509 extension profiles (root, intermediate, server, client, sub-CA)
docs/01..09                 one write-up per step: goal, flow, commands, results, lessons, limits
scripts/
  verify-openssl.sh         step 1  PQC algorithms present?
  hybrid-kex.sh             step 2  X25519MLKEM768 vs X25519
  ml-dsa-pki.sh             step 3  ML-DSA-65 PKI + mTLS
  dual-cert.sh              step 4  ML-DSA + RSA on one server
  composite.sh              step 5  RFC 10073 composite certs (needs hybrid-provider)
  negative-interop.sh       step 6  negative tests, TLS 1.2, HRR, Java, public sites (NET=1)
  TlsProbe.java             step 6  minimal JSSE client
  pqc-inventory.py          step 7  crypto inventory (stdlib Python + openssl)
  inventory-gate.sh         step 8  inventory as a CI policy gate
  run-all.sh                runs everything, summary + exit code
```

## Key numbers

| Item | Classical | Post-quantum | Source |
|---|---|---|---|
| Key share, ClientHello | X25519: 294 B hello | X25519MLKEM768: 1,470 B hello | step 2 |
| Key share, ServerHello | 122 B | 1,210 B | step 2 |
| Server cert (DER) | RSA-3072: 1,119 B | ML-DSA-65: 5,588 B; composite: 6,373 B | steps 3-5 |
| Public key | ECDSA P-256: 65 B | ML-DSA-65: 1,952 B | step 3 |
| Signature | ECDSA P-256: ~71 B | ML-DSA-65: 3,309 B | step 3 |

PQ key exchange costs about 1.2 KB each way; PQ authentication costs much more, roughly 10 KB of certificates for leaf + intermediate.

## Lessons learned

1. **Key exchange and authentication are separate migrations.** Hybrid ML-KEM protects against harvest-now-decrypt-later today and is one `-groups` flag in OpenSSL 3.5. PQ certificates are a PKI project: new roots, client trust distribution, bigger handshakes.
2. **The public web is in the middle.** Cloudflare and Google negotiated X25519MLKEM768 with my client but signed with ECDSA; github.com (on 2026-12-10, from my laptop) was fully classical. An inventory must record the negotiated group, not only the certificate.
3. **Dual certs keep old clients working, but there is no fallback on trust.** The server picks a chain from the client's offered signature algorithms, not from what it trusts. A client that can do ML-DSA but lacks the PQ root simply fails. Rollout order: distribute PQ roots to clients first, then enable PQ certs on servers.
4. **Composite certs give AND-security but break old clients.** Both halves must verify (tampering either one fails), but a client without composite support cannot even decode the key, and TLS code points for composites are not standardised yet.
5. **X.509 negative tests carry over unchanged.** Hostname (62), expiry (10), unknown CA (18), purpose (26) and pathlen (25) errors are identical for ML-DSA. Existing test suites stay valid; the algorithm under them changes.
6. **ML-DSA needs TLS 1.3.** TLS 1.2 clients get `no shared cipher` from an ML-DSA-only server, and from a dual-cert server they lose both PQ key exchange and PQ auth.
7. **Ecosystem gaps are the real blockers.** Java 25 parses ML-DSA certs and imports them with keytool, but JSSE cannot use them in TLS and has no hybrid groups (that arrives in JDK 27). oqs-provider, the tool in my original plan, had already dropped composite support.
8. **Negative tests must check *why* it failed.** My automated composite test had a bug (`openssl verify` options after the file name) that made a "should fail" check pass for the wrong reason. Grepping for the specific error, and running the automation on the real target, caught it.
9. **Readiness is not validity.** The inventory grades algorithms; a tampered or rogue cert can still score "PQC". Inventory and verification are two different controls.

## How I'd test a PQC migration in an enterprise

This is the approach the lab rehearses, scaled up:

1. **Inventory first.** Find every certificate, key and TLS endpoint, with algorithm, key size, expiry, issuer and the *negotiated* group, plus what a legacy client gets ([step 7](docs/07-inventory.md)). Count copies of each root: one rotation means touching every copy.
2. **Hybrid key exchange next.** Lowest risk, biggest early win (harvest-now-decrypt-later). Test ClientHello size against MTU-sensitive middleboxes, HelloRetryRequest cost, and no-shared-group behaviour ([step 2](docs/02-hybrid-kex.md), [6 B3](docs/06-negative-interop.md)).
3. **PQ certificates in a private PKI.** Mirror production profiles (EKU, SAN, pathlen, validity), then mTLS ([step 3](docs/03-ml-dsa-pki.md)).
4. **Pick a migration pattern per population.** Dual certs where classical clients must keep working; composites only where every client is upgraded ([steps 4](docs/04-dual-cert.md), [5](docs/05-composite.md)).
5. **Interop matrix.** Every client stack (OpenSSL, Java, browsers, .NET, appliances) against every server config, including TLS 1.2 ([step 6](docs/06-negative-interop.md)).
6. **Negative and fallback tests.** Same X.509 negatives as today, plus "PQ-capable client without PQ root", "old client vs PQ-only server", and client configs that ignore verify errors.
7. **Performance.** Handshake bytes and latency, certificate chain size, CPU on load balancers.
8. **Rollout gates.** Inventory policy in CI ([step 8](docs/08-ci.md)): start by failing on classical key exchange, tighten to PQ authentication per system as clients catch up; legacy-client probe to catch lockouts before users do.

## Limitations

- One laptop, localhost servers, one OpenSSL build on both ends for most tests. Interop covers Java 25 and two public sites only.
- No CRL/OCSP, HSMs, managed CA, load balancers, browsers or performance timing.
- Composite TLS uses hybrid-provider's private-use code point, so it only proves two copies of that provider interoperate. The provider is experimental and self-described as not for production.
- Results reflect tool versions on 2026-12-10: OpenSSL 3.5.5, OpenJDK 25.0.5, hybrid-provider `0f126b9`.

## Tools and references

- OpenSSL 3.5 (ML-KEM, ML-DSA, SLH-DSA in the default provider)
- FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)
- RFC 10073, composite ML-DSA signatures for X.509
- [hybrid-provider](https://github.com/baentsch/hybrid-provider) (experimental, used for step 5)
- JEP 497 (ML-DSA in the JDK), JEP 527 (hybrid key exchange in JDK 27 TLS)

## License

MIT, see [LICENSE](LICENSE).
