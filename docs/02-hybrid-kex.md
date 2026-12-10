# Step 2: Hybrid post-quantum key exchange in TLS 1.3

Personal lab project. Nothing here is production. Everything runs on localhost with a throwaway self-signed certificate.

## Goal

Show that OpenSSL 3.5.5 negotiates the hybrid group **X25519MLKEM768** (classical X25519 combined with ML-KEM-768 from FIPS 203), compare it with classical **X25519**, measure what it costs on the wire, and confirm that a client with no shared group gets refused.

## Setup

| Item | Value |
|---|---|
| OpenSSL | 3.5.5, default provider (no oqs-provider) |
| Server cert | Self-signed, ECDSA P-256, `CN=localhost` (authentication stays classical; ML-DSA comes in step 3) |
| Server | `openssl s_server -tls1_3 -groups X25519MLKEM768:X25519` on port 4433 |

## Commands I ran (one at a time)

```
mkdir -p ~/pqc-pki-lab/step2 && cd ~/pqc-pki-lab/step2
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout server.key -out server.crt -days 30 -subj "/CN=localhost"
openssl s_server -accept 4433 -cert server.crt -key server.key -tls1_3 -groups X25519MLKEM768:X25519 -www > server.log 2>&1 &
openssl s_client -connect localhost:4433 -groups X25519MLKEM768 -brief < /dev/null
openssl s_client -connect localhost:4433 -groups X25519 -brief < /dev/null
openssl s_client -connect localhost:4433 -groups X25519MLKEM768 -msg < /dev/null 2>&1 | grep -E "ClientHello|ServerHello"
openssl s_client -connect localhost:4433 -groups X25519 -msg < /dev/null 2>&1 | grep -E "ClientHello|ServerHello"
openssl s_client -connect localhost:4433 -groups secp256r1 -brief < /dev/null
```

Or run everything at once: `bash scripts/hybrid-kex.sh` (prints PASS/FAIL and exits non-zero on failure, so CI can use it).

## Results (2026-12-10)

| Client offers | Result | Key exchange reported |
|---|---|---|
| X25519MLKEM768 | Connected, TLS 1.3, TLS_AES_256_GCM_SHA384 | `Negotiated TLS1.3 group: X25519MLKEM768` |
| X25519 | Connected, TLS 1.3, TLS_AES_256_GCM_SHA384 | `Peer Temp Key: X25519, 253 bits` |
| secp256r1 (not accepted by server) | Refused | `tls alert handshake failure ... SSL alert number 40` |

In both successful runs the signature was `ecdsa_secp256r1_sha256`. So this setup gives post-quantum *confidentiality* (protection against harvest-now-decrypt-later) and only classical *authentication*.

### Handshake message sizes (from `-msg`, hex converted to bytes)

| Message | X25519 | X25519MLKEM768 | Difference |
|---|---|---|---|
| ClientHello | 294 | 1,470 | +1,176 |
| ServerHello | 122 | 1,210 | +1,088 |

Expected from the specs: an X25519 key share is 32 bytes. The hybrid client share is 1,216 bytes (ML-KEM-768 encapsulation key 1,184 + X25519 32), and the hybrid server share is 1,120 bytes (ML-KEM-768 ciphertext 1,088 + X25519 32). The ServerHello difference matches exactly (+1,088). The ClientHello difference is 8 bytes less than the expected +1,184. Other ClientHello fields must differ slightly between the two runs, and I haven't pinned that down yet.

## What I learned

- In OpenSSL 3.5, hybrid PQ key exchange needs no plugins. It is one `-groups` flag.
- The cost is size, not speed: roughly 1.2 KB more in each direction. A 1,470-byte ClientHello is close to a typical 1,500-byte Ethernet MTU, so larger hybrids (such as X448MLKEM1024) or extra extensions can push it into a second TCP segment. That is a known source of trouble with older middleboxes.
- Hybrid means an attacker has to break **both** X25519 and ML-KEM-768 to recover the session key.
- The negative test matters: with no shared group the server refuses with alert 40 (handshake_failure) and does not silently fall back.
- Key exchange and authentication are separate problems. This step covers only the first. Step 3 builds an ML-DSA PKI for the second.

## Limitations

Localhost only, one OpenSSL build talking to itself, self-signed cert with verification errors ignored, no performance timing. This is a functional demo, not an interop or performance study (interop comes in step 6).
