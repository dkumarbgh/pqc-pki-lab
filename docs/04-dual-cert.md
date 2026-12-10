# Step 4: Dual certificates (RSA + ML-DSA on one TLS server)

Personal lab project. Nothing here is production. Throwaway keys, localhost only, one OpenSSL build (3.5.5) on both ends.

## Goal

Run **one** TLS 1.3 server that holds **two** certificate chains:

- a post-quantum chain, all ML-DSA-65 (reused from step 3), and
- a classical chain, all RSA-3072 (new in this step).

Then show which chain a client gets depending on the signature algorithms it offers in its ClientHello, and document the fallback behaviour, including where it does *not* fall back.

This is the "dual-certificate" or "parallel PKI" migration pattern: old clients keep getting RSA, PQ-capable clients get ML-DSA, from the same endpoint. It is different from a *composite* certificate (one cert holding both keys), which is step 5.

## How the server picks a certificate (TLS 1.3)

1. The client sends `signature_algorithms` in its ClientHello: the list of handshake signature schemes it accepts, in its order of preference.
2. The server walks that list (client order by default) and stops at the first scheme it holds a certificate for.
3. It sends that cert's chain and signs the handshake (CertificateVerify) with that cert's key.
4. The client then verifies the chain against its own trust store. The server never looks at which roots the client trusts.

OpenSSL 3.5's default client list starts with `mldsa65:mldsa87:mldsa44` (we saw the same order in the server's CertificateRequest in step 3), so a default 3.5 client gets ML-DSA.

## Flow (for the diagram)

```
                       ┌──────────────── s_server :4445 ─────────────────┐
                       │ slot 1 (-cert):  localhost  ML-DSA-65           │
                       │   chain: PQC Lab Intermediate → PQC Lab Root    │
                       │ slot 2 (-dcert): localhost  RSA-3072            │
                       │   chain: Classic Lab Intermediate → Classic Root│
                       └──────────────────────────────────────────────────┘
 Client A  sigalgs: default (mldsa65 first)    ──► ML-DSA chain ──► verify vs both-roots  ✔
 Client B  sigalgs: rsa_pss_rsae_sha256 only   ──► RSA chain    ──► verify vs both-roots  ✔
 Client C  sigalgs: rsa_pss…, then mldsa65     ──► RSA chain (client order wins)          ✔
 Client D  sigalgs: ecdsa_secp256r1_sha256     ──► no matching cert ──► alert 40          ✘ (expected)
 Client E  default sigalgs, trusts RSA root only ─► ML-DSA chain ─► error 20, no fallback ✘ (expected)
```
Key exchange stays `X25519MLKEM768` (step 2) for every client, so only the authentication side changes.

## Commands I ran (one at a time)

Work folder, reusing step 3's extension profiles:
```
mkdir -p ~/pqc-pki-lab/step4
cd ~/pqc-pki-lab/step4
cp ../step3/ext.cnf .
```
RSA-3072 root, intermediate and server cert (same profiles as step 3; `-sha256` picks sha256WithRSAEncryption):
```
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out rsa-root.key
openssl req -new -key rsa-root.key -subj "/CN=Classic Lab Root CA" -out rsa-root.csr
openssl x509 -req -in rsa-root.csr -signkey rsa-root.key -days 3650 -sha256 -extfile ext.cnf -extensions root_ca -out rsa-root.crt
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out rsa-int.key
openssl req -new -key rsa-int.key -subj "/CN=Classic Lab Intermediate CA" -out rsa-int.csr
openssl x509 -req -in rsa-int.csr -CA rsa-root.crt -CAkey rsa-root.key -CAcreateserial -days 1825 -sha256 -extfile ext.cnf -extensions int_ca -out rsa-int.crt
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out rsa-server.key
openssl req -new -key rsa-server.key -subj "/CN=localhost" -out rsa-server.csr
openssl x509 -req -in rsa-server.csr -CA rsa-int.crt -CAkey rsa-int.key -CAcreateserial -days 90 -sha256 -extfile ext.cnf -extensions server -out rsa-server.crt
openssl verify -CAfile rsa-root.crt -untrusted rsa-int.crt rsa-server.crt
openssl x509 -in rsa-server.crt -outform DER | wc -c
```
A trust store holding both roots (a client that trusts both PKIs):
```
cat ../step3/root.crt rsa-root.crt > both-roots.crt
```
One server, two chains (`-cert/-key/-cert_chain` = ML-DSA, `-dcert/-dkey/-dcert_chain` = RSA):
```
openssl s_server -accept 4445 -cert ../step3/server.crt -key ../step3/server.key -cert_chain ../step3/int.crt -dcert rsa-server.crt -dkey rsa-server.key -dcert_chain rsa-int.crt -tls1_3 -groups X25519MLKEM768 -www > dual.log 2>&1 &
```
Client A, default (PQC-capable) client:
```
openssl s_client -connect localhost:4445 -CAfile both-roots.crt -verify_hostname localhost -verify_return_error -groups X25519MLKEM768 < /dev/null 2>&1 | grep -E "i:|signature type|group|return code"
```
Client B, classical-only client (offers only RSA schemes):
```
openssl s_client -connect localhost:4445 -CAfile both-roots.crt -verify_hostname localhost -verify_return_error -groups X25519MLKEM768 -sigalgs "rsa_pss_rsae_sha256:rsa_pkcs1_sha256" < /dev/null 2>&1 | grep -E "i:|signature type|group|return code"
```
Client C, supports both but prefers RSA:
```
openssl s_client -connect localhost:4445 -CAfile both-roots.crt -verify_hostname localhost -verify_return_error -groups X25519MLKEM768 -sigalgs "rsa_pss_rsae_sha256:rsa_pkcs1_sha256:mldsa65" < /dev/null 2>&1 | grep -E "i:|signature type|return code"
```
Client D, negative: offers only ECDSA, which neither chain can serve:
```
openssl s_client -connect localhost:4445 -CAfile both-roots.crt -groups X25519MLKEM768 -sigalgs "ecdsa_secp256r1_sha256" -brief < /dev/null
grep -i "suitable" dual.log
```
Client E, negative: PQC-capable, but trusts only the RSA root:
```
openssl s_client -connect localhost:4445 -CAfile rsa-root.crt -verify_hostname localhost -verify_return_error -groups X25519MLKEM768 < /dev/null 2>&1 | grep -E "i:|verify error|error"
```
Stop the server:
```
pkill -f "accept 4445"
```

Or run everything at once: `bash scripts/dual-cert.sh` (builds both chains in a temp folder, PASS/FAIL per check, non-zero exit on failure, so CI can use it).

## Results (2026-12-10)

| Client | Offers | Expected | Got |
|---|---|---|---|
| A | default list (mldsa65 first) | ML-DSA chain (`i:CN = PQC Lab Intermediate CA`), `Peer signature type: mldsa65`, `Verify return code: 0 (ok)` | `i:CN=PQC Lab Intermediate CA`, `i:CN=PQC Lab Root CA`, `Peer signature type: mldsa65`, `Negotiated TLS1.3 group: X25519MLKEM768`, `Verify return code: 0 (ok)` |
| B | `rsa_pss_rsae_sha256:rsa_pkcs1_sha256` | RSA chain (`i:CN = Classic Lab Intermediate CA`), `rsa_pss_rsae_sha256`, `0 (ok)` | `i:CN=Classic Lab Intermediate CA`, `i:CN=Classic Lab Root CA`, `Peer signature type: rsa_pss_rsae_sha256`, `X25519MLKEM768`, `Verify return code: 0 (ok)` |
| C | RSA first, then `mldsa65` | RSA chain (client order wins) | `i:CN=Classic Lab Intermediate CA`, `i:CN=Classic Lab Root CA`, `Peer signature type: rsa_pss_rsae_sha256`, `Verify return code: 0 (ok)` |
| D | `ecdsa_secp256r1_sha256` only | Refused: `alert handshake failure` (alert 40); server log: `no suitable signature algorithm` | Client: `ssl/tls alert handshake failure ... SSL alert number 40`. Server log: `tls_choose_sigalg:no suitable signature algorithm` |
| E | default list, trusts only RSA root | Gets the ML-DSA chain, then `verify error:num=20:unable to get local issuer certificate`; no retry with RSA | Chain `i:CN=PQC Lab Intermediate CA`, `i:CN=PQC Lab Root CA`; `verify error:num=20:unable to get local issuer certificate`, `certificate verify failed`, `Verification error: unable to get local issuer certificate`. Handshake aborted, no RSA retry |

| Size | ML-DSA-65 server cert | RSA-3072 server cert |
|---|---|---|
| DER bytes | 5,588 (step 3) | 1,119 |

## What I learned

- Certificate choice is driven by the client's `signature_algorithms`, not by what it trusts. A client that *can* do ML-DSA but doesn't yet trust the PQ root (client E) breaks, and TLS does not retry with the RSA cert. Rollout order in a real migration: distribute the PQ root to clients first, then enable the ML-DSA cert on servers.
- The same port served the ML-DSA chain to client A and the RSA chain to client B, both with X25519MLKEM768 key exchange. So a dual-cert server can add PQ authentication without breaking classical clients.
- Cert size on the wire: RSA-3072 leaf 1,119 bytes against 5,588 for ML-DSA-65 (about 5x), before counting the intermediates.
- Client A printed `Verify return code` three times: once for the handshake and once for each of the two post-handshake session tickets. Not an error.
- The client's order decides by default: client C offered mldsa65 too but listed RSA first, and got RSA. OpenSSL's server can override that with `-serverpref`, which is a policy choice.
- Why `rsa_pkcs1_sha256` is in client B's list: TLS 1.3 handshake signatures with RSA must be RSA-PSS, but our RSA certs themselves are signed with PKCS#1 v1.5 (sha256WithRSAEncryption), so the client lists that scheme as acceptable for certificate signatures.
- RSA leaf has `digitalSignature` only, like the ML-DSA leaf. That is enough for TLS 1.3 (no RSA key transport). A TLS 1.2 RSA-key-exchange client would also need `keyEncipherment`, which we did not test.
- TLS 1.3 also has a `certificate_authorities` extension that would let a client say which roots it trusts. We did not test it, and OpenSSL's s_server does not use it to choose a cert.

## Limitations

One server process, OpenSSL on both ends, localhost, TLS 1.3 only. Real "classical-only" clients (old Java, old browsers) are simulated with `-sigalgs`; true interop is step 6. Composite certs are step 5.

The script was dry-run in a container with OpenSSL 3.0 using ECDSA P-256 as a stand-in for ML-DSA (3.0 has no ML-DSA). All checks passed there; the ML-DSA run on 3.5.5 is the real result. Since step 8 the full script also runs end to end in CI (ubuntu:26.04, OpenSSL 3.5.5) on every push.
