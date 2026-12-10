# Step 7: Crypto inventory

Personal lab project. Nothing here is production. The scanner reads my own lab certs and makes read-only TLS handshakes to localhost and a few public websites.

## Goal

Every PQC migration plan starts the same way: **find all the RSA and ECC before you migrate it.** You can't replace what you can't see. This step builds a small inventory tool and runs it over everything steps 2 to 6 produced.

`scripts/pqc-inventory.py` (Python 3 standard library + the `openssl` command, no pip installs):

- **Cert files:** walks folders for `*.crt *.pem *.cer *.der`, reads every certificate (PEM bundles too), and de-duplicates by SHA-256 fingerprint, so the same root copied into five step folders is one row ("same cert in 5 files").
- **TLS endpoints:** runs `openssl s_client` against `host:port`, records TLS version, **negotiated key-exchange group**, the server's leaf cert and the verify result.
- **Two client profiles (`--legacy`):** each endpoint is probed twice, as a modern PQ-capable client and as a classical-only client (no ML-KEM groups, no ML-DSA sigalgs). That shows what old clients get, which is the "agility" half of the question.
- **Output:** a table on screen, plus `--csv` and `--json` files. `--fail-on CLASSICAL` exits with code 3 if any row is classical, which step 8 (CI) can use as a gate.

### Why it decodes certs itself

The script reads the certificate's DER bytes with its own ~40-line ASN.1 reader and looks up the algorithm **OIDs**, instead of parsing `openssl x509 -text`. Two reasons:

1. Step 5 showed that stock OpenSSL 3.5.5 can't even print a composite cert (it doesn't know OID `1.3.6.1.5.5.7.6.41`). An inventory tool that needs a provider for every algorithm it might meet will go blind exactly where it matters. OIDs are stable; text output is not.
2. Real inventories meet certs from many tools and versions. Matching on OIDs is how commercial scanners do it.

`openssl s_client` is still used for the TLS part, because Python's `ssl` module can't tell you the negotiated group.

### Readiness labels

Per certificate (key algorithm + signature algorithm):

| Label | Meaning | Example from this lab |
|---|---|---|
| `PQC` | key and signature are post-quantum (ML-DSA, SLH-DSA) | step 3 ML-DSA-65 chain |
| `HYBRID` | composite: PQ + classical in one key/signature | step 5 composite chain |
| `MIXED` | PQ key signed by a classical CA, or the reverse | (none in the lab, tested with a fake cert) |
| `CLASSICAL` | RSA, ECDSA, EdDSA: breakable by a quantum computer, **migrate** | step 2 P-256, step 4 RSA chain |
| `UNKNOWN` | OID the tool doesn't know | |

For a self-signed root only the key counts: a root's signature on itself adds no trust.

Per TLS endpoint (key exchange + leaf cert):

| Label | Key exchange | Cert | What it means |
|---|---|---|---|
| `PQC` | ML-KEM (hybrid or pure) | PQC or HYBRID | protected against harvest-now-decrypt-later **and** future forgery |
| `PQ-KEX` | ML-KEM | classical | traffic recorded today stays secret; authentication still classical. What Cloudflare and Google served in step 6 |
| `MIXED` | classical | PQ cert | odd; usually a client that can't do ML-KEM |
| `CLASSICAL` | classical | classical | migrate |
| `FAILED` | handshake failed | | the note says why |

Extra notes per row: `EXPIRED`, `expires in Nd` (default 30 days, `--warn-days`), `weak RSA` (< 2048), `SHA-1 sig`, `CA`, `chain N`, `verify <code>`.

## Flow (for the diagram)

```
 INPUTS                                   pqc-inventory.py                                   OUTPUTS
 ~/pqc-pki-lab/step2..6                   ┌───────────────────────────────────────┐
  *.crt *.pem *.cer *.der  ─────────────► │ 1. file walker → PEM/DER splitter      │
                                          │ 2. dedupe by SHA-256 fingerprint      │
 hosts.txt                                │ 3. DER/ASN.1 reader → OIDs            │       table (screen)
  localhost:4447  (step 6, PQ-only)       │    key alg + size, sig alg, expiry,   │ ───►  inventory.csv
  localhost:4449  (step 6, dual cert)     │    subject, issuer, CA flag           │       inventory.json
  www.cloudflare.com                      │ 4. OID → family: classical/pqc/hybrid │       exit code 3 if
  www.google.com                          │ 5. label: PQC / HYBRID / MIXED /      │       --fail-on matches
  github.com              ──┐             │    CLASSICAL / PQ-KEX / FAILED        │       (gate for step 8 CI)
                            │             └───────────────▲───────────────────────┘
                            │   for each host, two probes  │ leaf cert (PEM), group,
                            ▼                              │ TLS version, verify code
                    openssl s_client -showcerts ───────────┘
                     [pq]     default 3.5.5 client: X25519MLKEM768 + ML-DSA sigalgs
                     [legacy] -groups X25519:P-256:P-384, classical -sigalgs only
```

Expected picture:

```
 step3 ML-DSA chain, step6 test certs ...... PQC
 step5 composite chain ...................... HYBRID   (read without the provider!)
 step2 P-256, step4 RSA chain ............... CLASSICAL
 :4447 [pq] PQC        [legacy] FAILED   (PQ-only server: old clients locked out)
 :4449 [pq] PQC        [legacy] CLASSICAL (dual cert: old clients get RSA + X25519)
 public sites [pq] PQ-KEX   [legacy] CLASSICAL
```

## Commands (one at a time)

### Setup

From a clone of this repo, in Ubuntu:
```
mkdir -p ~/pqc-pki-lab/step7
cd ~/pqc-pki-lab/step7
cp <repo>/scripts/pqc-inventory.py .
python3 --version
python3 pqc-inventory.py --help
```
`python3` ships with Ubuntu 26.04. `--help` lists every option; nothing is installed.

### Part 1: scan the cert files

```
python3 pqc-inventory.py ~/pqc-pki-lab --csv files.csv --json files.json
```
Walks every step folder. One row per distinct cert; copies are counted in the notes.

See the copies instead of hiding them:
```
python3 pqc-inventory.py ~/pqc-pki-lab --all | tail -n 3
```
`--all` gives one row per file. Compare the row count in the `Summary` line with Part 1.

### Part 2: start two lab servers (from step 6)

```
cd ~/pqc-pki-lab/step6
openssl s_server -accept 4447 -cert server.crt -key server.key -cert_chain int.crt -tls1_3 -groups X25519MLKEM768 -www > s4447.log 2>&1 &
openssl s_server -accept 4449 -cert server.crt -key server.key -cert_chain int.crt -dcert rsa-server.crt -dkey rsa-server.key -dcert_chain rsa-int.crt -groups X25519MLKEM768:X25519 -www > s4449.log 2>&1 &
cd ~/pqc-pki-lab/step7
```
4447 is PQ-only (ML-DSA cert, hybrid group only). 4449 is the migration server (ML-DSA + RSA certs, hybrid + X25519).

### Part 3: scan the endpoints

The host list, as one line (`\n` = new line):
```
printf 'localhost:4447\nlocalhost:4449\nwww.cloudflare.com\nwww.google.com\ngithub.com\n' > hosts.txt
cat hosts.txt
```
No port means 443.

```
python3 pqc-inventory.py --hosts-file hosts.txt --legacy --cafile ../step6/both-roots.crt --csv tls.csv --json tls.json
```
`--legacy` probes each host twice. `--cafile` adds the lab roots to Ubuntu's system CA bundle (the script merges them into a temp file), so both lab and public chains verify.

### Part 4: everything in one report, used as a gate

```
python3 pqc-inventory.py ~/pqc-pki-lab --hosts-file hosts.txt --legacy --cafile ../step6/both-roots.crt --csv inventory.csv --json inventory.json --fail-on CLASSICAL ; echo "exit code: $?"
```
Expect `exit code: 3`, because the lab still has classical certs on purpose (the RSA chain from step 4). That is what a CI job would turn into a red build.

Look at the CSV and one JSON row:
```
column -s, -t < inventory.csv | less -S
python3 -c "import json; print(json.dumps(json.load(open('inventory.json'))['rows'][0], indent=2))"
```
In `less`, arrow keys scroll sideways, `q` quits.

### Stop the servers

```
pkill -f "accept 444"
```

## Results (2026-12-10, OpenSSL 3.5.5, run by hand)

| # | Check | Expected | Got |
|---|---|---|---|
| 1 | step 3 ML-DSA root/int/server/client | `ML-DSA-65`, sig `ML-DSA-65`, `PQC`; root and int marked `CA` | root, int, server, client all `ML-DSA-65` / `PQC`; root and int `CA`; root found in 4 files |
| 2 | step 5 composite chain | key and sig `ML-DSA-65+RSA-3072 comp`, `HYBRID` (no provider loaded) | root, int, server `HYBRID`, read without the provider. Tampered `bad-mldsa.der` and `bad-rsa.der` also `HYBRID` with no warning (see What I learned) |
| 3 | step 4 RSA chain, step 2 cert | `RSA-3072` / `EC P-256`, `CLASSICAL` | RSA root/int/server `RSA-3072`, `sha256WithRSA`; step 2 `EC P-256`, note `expires in 29d` |
| 4 | step 6 `expired.crt` | `PQC`, note `EXPIRED` | `PQC`, `EXPIRED`, days `-678` |
| 5 | step 6 `rogue.crt` | `PQC` (readiness is not trust) | `PQC`, `CA` |
| 6 | de-dup | root/int rows say `same cert in N files`; `--all` shows more rows | 17 distinct certs; notes `same cert in 2/3/4 files` |
| 7 | :4447 [pq] | `X25519MLKEM768`, `ML-DSA-65`, `PQC`, verify ok | `X25519MLKEM768`, `ML-DSA-65`, `PQC`, `chain 2` |
| 8 | :4447 [legacy] | `FAILED` (no common sigalg/group) | `FAILED`, `ssl/tls alert handshake failure` (alert 40) |
| 9 | :4449 [pq] | `X25519MLKEM768`, `ML-DSA-65`, `PQC` | `X25519MLKEM768`, `ML-DSA-65`, `PQC` |
| 10 | :4449 [legacy] | `X25519`, `RSA-3072`, `CLASSICAL` | `X25519`, `RSA-3072`, `sha256WithRSA`, `CLASSICAL`: the dual cert keeps old clients working |
| 11 | cloudflare / google [pq] | `X25519MLKEM768`, `EC P-256`, `PQ-KEX` | both `X25519MLKEM768`, `EC P-256`, `ecdsa-with-SHA256`, `PQ-KEX` |
| 12 | cloudflare / google [legacy] | `X25519`, `CLASSICAL` | both `X25519`, `CLASSICAL` |
| 13 | github.com | record whatever it negotiates | `X25519` for **both** clients, `EC P-256`, `CLASSICAL`: no hybrid group offered to OpenSSL 3.5.5 on 2026-12-10 |
| 14 | `--fail-on CLASSICAL` | `exit code: 3` | 27 rows (17 certs + 10 probes): `CLASSICAL=9 FAILED=1 HYBRID=5 PQ-KEX=2 PQC=10`, `exit code: 3` |

## What I learned

- **Copies hide in plain sight.** 17 distinct certs, but the ML-DSA root sits in 4 files and the RSA root in 4. In a real estate, one root rotation means finding every copy; fingerprint dedupe turns that into a count.
- **Reading OIDs beats asking OpenSSL.** The composite chain was inventoried with no provider loaded, where `openssl x509 -text` fails.
- **An inventory is not a validator.** The tampered composite certs from step 5 look exactly like good ones: same algorithms, same dates. Inventory answers "what crypto is deployed", not "is it valid". Signature and chain checks stay with `openssl verify` (steps 3 to 6).
- **Readiness is not trust.** `rogue.crt` (self-signed, unknown CA) scores `PQC` just like the real chain. The label grades the algorithm, nothing else.
- **`CA` on test leaves.** step 2 `server.crt` and step 6 `rogue.crt` are flagged `CA` because `openssl req -x509` adds `CA:TRUE` by default. A self-signed server cert that is also a CA is a finding a real inventory should raise.
- **Expiry shows up even in a lab.** The step 2 cert expires in 29 days; the expired cert shows `-678` days.

- **One scan, three migration states.** Cloudflare and Google: PQ key exchange, classical certs. github.com (2026-12-10, from my laptop): fully classical even for a PQ-capable client. The lab's 4449: PQ for new clients, RSA for old ones. An inventory has to record the group, not just the cert, or the first two look identical to the third.
- **The legacy probe shows who you'd lock out.** The PQ-only server (4447) refused the classical client with alert 40. The dual-cert server (4449) served it RSA + X25519. Same certs, different server config, very different blast radius.
- **First run bug: `-CAfile` replaces the system trust store.** With `--cafile both-roots.crt`, every public site showed `verify 20 unable to get local issuer certificate`, because s_client then trusted only the lab roots. Fixed: the script now builds a temporary bundle of the system CAs plus the lab roots. Re-run confirmed Cloudflare, Google and github.com verify cleanly (`chain 3`, no verify note). Lesson for real scanners: a verify error in an inventory can be the scanner's trust config, not the target.

- **The gate works.** `--fail-on CLASSICAL` returned exit code 3 on the combined report, which is what step 8's CI job will turn into a red build.

## Limitations

- Lab tool, not a product. It finds certs only in files with cert extensions and only on endpoints you list. A real inventory also covers keystores (JKS/PKCS#12), HSMs, SSH keys, code-signing, S/MIME, libraries linked into binaries and cloud KMS, and discovers endpoints by network scanning.
- Labels look at the leaf cert and the negotiated group only. Chain certs are listed by `chain N` but not graded on the TLS rows.
- Composite OIDs: only `1.3.6.1.5.5.7.6.41` (checked in step 5) has a name; other OIDs in the RFC 10073 arc show as `composite .NN`.
- TLS facts come from OpenSSL 3.5.5's `s_client` text output, which can change between versions. The parsing was dry-run on OpenSSL 3.0 in a container with RSA, ECDSA and Ed25519 certs, plus fake certs carrying ML-DSA, SLH-DSA and composite OIDs; the real ML-DSA and composite runs were then done on my laptop with OpenSSL 3.5.5 (results above).
- One probe per client profile; no retries, no SNI variations, no IPv6.
