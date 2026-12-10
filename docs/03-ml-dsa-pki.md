# Step 3: ML-DSA PKI (root, intermediate, server and client certs) and mutual TLS

Personal lab project. Nothing here is production. Keys are unencrypted throwaway files on a laptop, and the "CA" is a few OpenSSL commands, not a managed CA.

## Goal

Build a small three-tier PKI where every key and every signature is **ML-DSA-65** (FIPS 204), verify the chains, then use the certs in TLS 1.3 together with the step 2 hybrid key exchange (X25519MLKEM768). That gives post-quantum *authentication* as well as post-quantum *confidentiality*. Finish with mutual TLS (client certs) and two negative tests.

## Design

| Cert | Subject CN | Issuer | Key / signature | Validity | Key extensions |
|---|---|---|---|---|---|
| Root CA | PQC Lab Root CA | itself | ML-DSA-65 | 10 years | CA:TRUE, keyCertSign, cRLSign |
| Intermediate CA | PQC Lab Intermediate CA | Root | ML-DSA-65 | 5 years | CA:TRUE, pathlen:0 |
| Server | localhost | Intermediate | ML-DSA-65 | 90 days | serverAuth, SAN DNS:localhost, IP:127.0.0.1, digitalSignature only |
| Client | lab-client | Intermediate | ML-DSA-65 | 90 days | clientAuth, digitalSignature only |

The extension profiles are in `configs/step3-ext.cnf`. Leaf certs have only `digitalSignature`, with no `keyEncipherment`, because ML-DSA is a signature-only algorithm and TLS 1.3 never encrypts with the cert key.

## Commands I ran (one at a time)

Work folder and extension profiles:
```
mkdir -p ~/pqc-pki-lab/step3 && cd ~/pqc-pki-lab/step3
printf '[root_ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\n[int_ca]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n[server]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n[client]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > ext.cnf
```
Root CA (self-signed):
```
openssl genpkey -algorithm ML-DSA-65 -out root.key
openssl req -new -key root.key -subj "/CN=PQC Lab Root CA" -out root.csr
openssl x509 -req -in root.csr -signkey root.key -days 3650 -extfile ext.cnf -extensions root_ca -out root.crt
openssl x509 -in root.crt -noout -text | grep -E "Issuer:|Subject:|Algorithm|CA:"
```
Intermediate CA (signed by the root):
```
openssl genpkey -algorithm ML-DSA-65 -out int.key
openssl req -new -key int.key -subj "/CN=PQC Lab Intermediate CA" -out int.csr
openssl x509 -req -in int.csr -CA root.crt -CAkey root.key -CAcreateserial -days 1825 -extfile ext.cnf -extensions int_ca -out int.crt
```
Server and client certs (signed by the intermediate):
```
openssl genpkey -algorithm ML-DSA-65 -out server.key
openssl req -new -key server.key -subj "/CN=localhost" -out server.csr
openssl x509 -req -in server.csr -CA int.crt -CAkey int.key -CAcreateserial -days 90 -extfile ext.cnf -extensions server -out server.crt
openssl genpkey -algorithm ML-DSA-65 -out client.key
openssl req -new -key client.key -subj "/CN=lab-client" -out client.csr
openssl x509 -req -in client.csr -CA int.crt -CAkey int.key -CAcreateserial -days 90 -extfile ext.cnf -extensions client -out client.crt
```
Chain checks and sizes:
```
openssl verify -CAfile root.crt -untrusted int.crt server.crt
openssl verify -CAfile root.crt -untrusted int.crt client.crt
openssl verify -CAfile root.crt server.crt
openssl x509 -in server.crt -outform DER | wc -c
openssl pkey -in server.key -pubout -outform DER | wc -c
```
TLS 1.3, server authentication only (port 4443, so the step 2 server on 4433 can keep running):
```
openssl s_server -accept 4443 -cert server.crt -key server.key -cert_chain int.crt -tls1_3 -groups X25519MLKEM768 -www > server.log 2>&1 &
openssl s_client -connect localhost:4443 -CAfile root.crt -verify_hostname localhost -verify_return_error -groups X25519MLKEM768 -brief < /dev/null
```
Mutual TLS (port 4444, server requires a client cert from our root):
```
openssl s_server -accept 4444 -cert server.crt -key server.key -cert_chain int.crt -CAfile root.crt -Verify 1 -verify_return_error -tls1_3 -groups X25519MLKEM768 -www > mtls.log 2>&1 &
openssl s_client -connect localhost:4444 -CAfile root.crt -verify_hostname localhost -cert client.crt -key client.key -cert_chain int.crt -groups X25519MLKEM768 -brief < /dev/null
openssl s_client -connect localhost:4444 -CAfile root.crt -groups X25519MLKEM768 -brief < /dev/null
grep -i "certificate" mtls.log
```

Or run everything at once: `bash scripts/ml-dsa-pki.sh` (PASS/FAIL per check, non-zero exit on failure, so CI can use it). Set `ALG=ML-DSA-44` or `ALG=ML-DSA-87` to try the other parameter sets.

## Results (2026-12-10)

| Check | Expected | Got |
|---|---|---|
| Cert signature algorithm | `ML-DSA-65` on all four certs | ML-DSA-65 on root and intermediate (checked with `-text`); server and client verified |
| server.crt and client.crt chain | `OK` | `server.crt: OK`, `client.crt: OK` (and `int.crt: OK` against the root) |
| Verify without intermediate | `error 20 ... unable to get local issuer certificate` | `error 20 at 0 depth lookup: unable to get local issuer certificate` |
| TLS 1.3, server auth | `Verification: OK`, group `X25519MLKEM768`, signature type ML-DSA-65 | `Signature type: mldsa65`, `Hash used: UNDEF`, `Verification: OK`, `Verified peername: localhost`, `Negotiated TLS1.3 group: X25519MLKEM768`, TLS_AES_256_GCM_SHA384 |
| mTLS with client cert | `CONNECTION ESTABLISHED` | Server log: `depth=2 CN=PQC Lab Root CA` → `depth=1 CN=PQC Lab Intermediate CA` → `depth=0 CN=lab-client`, each `verify return:1` |
| mTLS without client cert | server log: `peer did not return a certificate` | Client: `CONNECTION ESTABLISHED`, then `tlsv13 alert certificate required ... SSL alert number 116`. Server: `peer did not return a certificate` |

### Sizes

| Item | ML-DSA-65 (FIPS 204) | ECDSA P-256 (step 2), for comparison |
|---|---|---|
| Public key | 1,952 bytes raw (SPKI DER: 1,974) | 65 bytes raw |
| Signature | 3,309 bytes | ~71 bytes |
| Server cert (DER) | 5,588 bytes | |

The spec sizes are from FIPS 204. The DER numbers are from `wc -c` above. 5,588 ≈ 1,974 (SPKI) + 3,309 (signature) + ~305 bytes of names, validity, extensions and ASN.1 framing.

## What I learned

- Each cert carries one ML-DSA public key (1,952 B) and one ML-DSA signature (3,309 B), so a server sending leaf + intermediate puts roughly 10 KB of certificates on the wire, compared with about 1 to 2 KB for ECDSA. That is the real cost of PQ authentication, much bigger than the ~1.2 KB of step 2.
- Chain building: the server must send the intermediate (`-cert_chain`), or clients that only trust the root fail with error 20.
- `Hash used: UNDEF` is normal for ML-DSA: it hashes the message internally, so TLS doesn't pick a separate digest the way it does for `ecdsa_secp256r1_sha256`.
- `Can't use SSL_get_servername` is a harmless s_client note: the server didn't acknowledge the SNI name, because s_server was given no `-servername` setting.
- Key usage for a signature-only algorithm: `digitalSignature` only.
- With mTLS the server refuses a client that sends no certificate (`-Verify 1`). In TLS 1.3 the client first prints `CONNECTION ESTABLISHED` and only gets alert 116 (`certificate_required`) on its next read, because the client sends its Certificate after it has already processed the server's Finished. So a test that only greps for "CONNECTION ESTABLISHED" would wrongly pass. Check the alert or the server log instead.
- The server's CertificateRequest advertised `id-ml-dsa-65:id-ml-dsa-87:id-ml-dsa-44` first, ahead of ECDSA, RSA-PSS and RSA, so OpenSSL 3.5 prefers ML-DSA by default when both sides support it.
- The step 2 to step 3 difference: step 2 was PQ confidentiality with classical authentication (`ecdsa_secp256r1_sha256`). Step 3 is PQ on both (`X25519MLKEM768` + `mldsa65`).

## Limitations

Localhost only, one OpenSSL build on both ends, no revocation (CRL/OCSP), no encrypted keys, no HSM. Interop with other stacks (Java, browsers) is step 6. Classical-vs-PQC cert selection is step 4.
