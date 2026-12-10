#!/usr/bin/env python3
"""Step 7: crypto inventory for the PQC PKI lab.

Scans certificate files and live TLS endpoints and reports, per certificate:
key type and size, signature algorithm, expiry, and (for endpoints) the TLS
version and negotiated key-exchange group. Each row gets a PQC-readiness label.

Lab use only. Python 3 standard library + the `openssl` command line.

Certificates are decoded by this script's own small DER reader, not by
`openssl x509 -text`, so it reads ML-DSA, SLH-DSA and composite (RFC 10073)
certs even where OpenSSL has no provider for them. `openssl s_client` is used
only to do the TLS handshake and hand back the server's chain.

Examples:
  pqc-inventory.py ~/pqc-pki-lab
  pqc-inventory.py --host www.cloudflare.com --host localhost:4445 --legacy
  pqc-inventory.py ~/pqc-pki-lab --hosts-file hosts.txt --csv inv.csv --json inv.json
"""
import argparse, csv, datetime as dt, hashlib, json, os, re, shlex, subprocess, sys

# ---------------------------------------------------------------- OID tables
# family: classical | pqc | hybrid
KEY_OIDS = {
    "1.2.840.113549.1.1.1": ("RSA", "classical"),
    "1.2.840.113549.1.1.10": ("RSA-PSS", "classical"),
    "1.2.840.10045.2.1": ("EC", "classical"),
    "1.2.840.10040.4.1": ("DSA", "classical"),
    "1.3.101.110": ("X25519", "classical"),
    "1.3.101.111": ("X448", "classical"),
    "1.3.101.112": ("Ed25519", "classical"),
    "1.3.101.113": ("Ed448", "classical"),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA-44", "pqc"),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", "pqc"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA-87", "pqc"),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM-512", "pqc"),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM-768", "pqc"),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM-1024", "pqc"),
}
for _i, _n in enumerate(["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
                         "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]):
    KEY_OIDS["2.16.840.1.101.3.4.3.%d" % (20 + _i)] = ("SLH-DSA-" + _n, "pqc")
# Composite ML-DSA (RFC 10073) lives under 1.3.6.1.5.5.7.6.x. Only .41 was
# checked in step 5; other arcs in that range are reported generically.
KEY_OIDS["1.3.6.1.5.5.7.6.41"] = ("ML-DSA-65+RSA-3072 comp", "hybrid")
COMPOSITE_ARC = "1.3.6.1.5.5.7.6."

SIG_OIDS = {
    "1.2.840.113549.1.1.5": "sha1WithRSA",
    "1.2.840.113549.1.1.11": "sha256WithRSA",
    "1.2.840.113549.1.1.12": "sha384WithRSA",
    "1.2.840.113549.1.1.13": "sha512WithRSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
}
CURVES = {"1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521",
          "1.3.36.3.3.2.8.1.1.7": "brainpoolP256r1", "1.3.36.3.3.2.8.1.1.11": "brainpoolP384r1"}


def alg_name(oid, table):
    if oid in table:
        return table[oid] if isinstance(table[oid], str) else table[oid][0]
    if oid in KEY_OIDS:
        return KEY_OIDS[oid][0]
    if oid.startswith(COMPOSITE_ARC):
        return "composite ." + oid[len(COMPOSITE_ARC):]
    return oid


def family(oid):
    if oid in KEY_OIDS:
        return KEY_OIDS[oid][1]
    if oid in SIG_OIDS:
        return "classical"
    if oid.startswith(COMPOSITE_ARC):
        return "hybrid"
    return "unknown"


# ---------------------------------------------------------------- DER reader
def tlv(b, i):
    """Return (tag, content_start, content_end) of the element at offset i."""
    tag, ln = b[i], b[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[i:i + n], "big")
        i += n
    return tag, i, i + ln


def kids(b, start, end):
    out, i = [], start
    while i < end:
        t, s, e = tlv(b, i)
        out.append((t, s, e))
        i = e
    return out


def oid_str(raw):
    first = raw[0]
    parts, v = [str(first // 40 if first < 80 else 2), str(first % 40 if first < 80 else first - 80)], 0
    for byte in raw[1:]:
        v = (v << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(v))
            v = 0
    return ".".join(parts)


def der_time(tag, raw):
    s = raw.decode()
    if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
        y = int(s[:2])
        s = ("19" if y >= 50 else "20") + s
    return dt.datetime.strptime(s[:14], "%Y%m%d%H%M%S").replace(tzinfo=dt.timezone.utc)


def name_cn(b, s, e):
    first = None
    for _, rs, re_ in kids(b, s, e):            # SET
        for _, as_, ae in kids(b, rs, re_):     # SEQ { OID, value }
            (ot, os_, oe), (vt, vs, ve) = kids(b, as_, ae)[:2]
            val = b[vs:ve].decode("utf-8", "replace")
            if oid_str(b[os_:oe]) == "2.5.4.3":
                return val
            first = first or val
    return first or "-"


def parse_cert(der):
    b = der
    _, cs, ce = tlv(b, 0)
    tbs, sigalg, _sig = kids(b, cs, ce)[:3]
    f = kids(b, tbs[1], tbs[2])
    if f[0][0] == 0xA0:                         # explicit version
        f = f[1:]
    _serial, _tsig, issuer, validity, subject, spki = f[:6]
    exts = next((x for x in f[6:] if x[0] == 0xA3), None)

    (nbt, nbs, nbe), (nat, nas, nae) = kids(b, validity[1], validity[2])
    not_after = der_time(nat, b[nas:nae])

    alg, bits = kids(b, spki[1], spki[2])[:2]
    alg_k = kids(b, alg[1], alg[2])
    key_oid = oid_str(b[alg_k[0][1]:alg_k[0][2]])
    pub = b[bits[1] + 1:bits[2]]                # skip the "unused bits" byte
    key = alg_name(key_oid, KEY_OIDS)
    size = ""
    if key in ("RSA", "RSA-PSS"):
        n = kids(pub, *tlv(pub, 0)[1:])[0]
        nbits = int.from_bytes(pub[n[1]:n[2]], "big").bit_length()
        key, size = "%s-%d" % (key, nbits), nbits
    elif key == "EC" and len(alg_k) > 1 and alg_k[1][0] == 0x06:
        curve = oid_str(b[alg_k[1][1]:alg_k[1][2]])
        key = "EC " + CURVES.get(curve, curve)
        size = {"P-256": 256, "P-384": 384, "P-521": 521}.get(CURVES.get(curve), "")
    else:
        size = "%dB" % len(pub)                 # PQ keys: report public key bytes

    so = kids(b, sigalg[1], sigalg[2])[0]
    sig_oid = oid_str(b[so[1]:so[2]])

    is_ca = False
    if exts:
        for _, es, ee in kids(b, *kids(b, exts[1], exts[2])[0][1:]):
            parts = kids(b, es, ee)
            if oid_str(b[parts[0][1]:parts[0][2]]) == "2.5.29.19":
                inner = kids(b, *tlv(b, parts[-1][1])[1:])
                is_ca = bool(inner) and inner[0][0] == 0x01 and b[inner[0][1]] != 0
    return {
        "subject": name_cn(b, subject[1], subject[2]),
        "issuer": name_cn(b, issuer[1], issuer[2]),
        "self_signed": b[subject[1]:subject[2]] == b[issuer[1]:issuer[2]],
        "is_ca": is_ca,
        "key": key, "key_size": size, "key_oid": key_oid, "key_family": family(key_oid),
        "sig": alg_name(sig_oid, SIG_OIDS), "sig_oid": sig_oid, "sig_family": family(sig_oid),
        "not_after": not_after,
        "sha256": hashlib.sha256(der).hexdigest(),
    }


PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S)


def pem_certs(data):
    import base64
    return [base64.b64decode(m.group(1)) for m in PEM_RE.finditer(data)]


# ---------------------------------------------------------------- labels
def cert_label(c):
    fams = {c["key_family"], c["sig_family"]}
    if c["self_signed"]:
        fams = {c["key_family"]}                # a root's self-signature adds no trust
    if "unknown" in fams:
        return "UNKNOWN"
    if fams <= {"pqc"}:
        return "PQC"
    if fams <= {"pqc", "hybrid"}:
        return "HYBRID"
    if fams == {"classical"}:
        return "CLASSICAL"
    return "MIXED"


def cert_notes(c, warn_days):
    n = []
    days = (c["not_after"] - dt.datetime.now(dt.timezone.utc)).days
    if days < 0:
        n.append("EXPIRED")
    elif days < warn_days:
        n.append("expires in %dd" % days)
    if c["key"].startswith("RSA") and isinstance(c["key_size"], int) and c["key_size"] < 2048:
        n.append("weak RSA")
    if "sha1" in c["sig"].lower() or "SHA1" in c["sig"]:
        n.append("SHA-1 sig")
    if c["is_ca"]:
        n.append("CA")
    return days, n


def group_family(g):
    if not g or g == "-":
        return "unknown"
    return "pqc" if "MLKEM" in g.upper().replace("-", "") else "classical"


def endpoint_label(kex_fam, cl):
    cert_pq = cl in ("PQC", "HYBRID")
    if kex_fam == "pqc" and cert_pq:
        return "PQC"
    if kex_fam == "pqc":
        return "PQ-KEX"     # harvest-now-decrypt-later protected; authentication still classical
    if cert_pq:
        return "MIXED"
    return "CLASSICAL"


# ---------------------------------------------------------------- scanners
FIELDS = ["source", "target", "client", "subject", "issuer", "key", "key_size", "sig", "not_after",
          "days_left", "tls_version", "group", "peer_sig", "verify", "label", "notes", "sha256"]


def row_from_cert(c, warn_days, **extra):
    days, notes = cert_notes(c, warn_days)
    r = dict.fromkeys(FIELDS, "")
    r.update(subject=c["subject"], issuer=c["issuer"], key=c["key"], key_size=c["key_size"], sig=c["sig"],
             not_after=c["not_after"].strftime("%Y-%m-%d"), days_left=days, label=cert_label(c),
             notes=notes, sha256=c["sha256"])
    r.update(extra)
    return r


CERT_EXT = (".crt", ".pem", ".cer", ".der")


def scan_paths(paths, warn_days, dedupe):
    rows, seen, files = [], {}, []
    for p in paths:
        p = os.path.expanduser(p)
        if os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = sorted(d for d in dirs if not d.startswith("."))
                files += [os.path.join(root, x) for x in sorted(names) if x.lower().endswith(CERT_EXT)]
        else:
            files.append(p)
    for f in files:
        try:
            data = open(f, "rb").read()
        except OSError as e:
            print("skip %s: %s" % (f, e), file=sys.stderr)
            continue
        ders = pem_certs(data) or ([data] if data[:1] == b"\x30" else [])
        for i, der in enumerate(ders):
            target = os.path.relpath(f) + ("#%d" % (i + 1) if len(ders) > 1 else "")
            try:
                c = parse_cert(der)
            except Exception as e:  # not a certificate we can read
                print("skip %s: cannot parse (%s)" % (target, e), file=sys.stderr)
                continue
            if dedupe and c["sha256"] in seen:
                seen[c["sha256"]]["_copies"] += 1
                continue
            r = row_from_cert(c, warn_days, source="file", target=target)
            r["_copies"] = 1
            seen[c["sha256"]] = r
            rows.append(r)
    for r in rows:
        copies = r.pop("_copies")
        if copies > 1:
            r["notes"].append("same cert in %d files" % copies)
    return rows


LEGACY_SIGALGS = ("ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ed25519:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:"
                  "rsa_pss_pss_sha256:rsa_pss_pss_sha384:RSA+SHA256:RSA+SHA384")


def probe(hostport, mode, args):
    host, _, port = hostport.rpartition(":") if ":" in hostport else (hostport, ":", "443")
    cmd = ["openssl", "s_client", "-connect", "%s:%s" % (host, port), "-servername", host, "-showcerts"]
    if args.cafile:
        cmd += ["-CAfile", args.cafile]
    if mode == "legacy":
        cmd += ["-groups", "X25519:P-256:P-384", "-sigalgs", LEGACY_SIGALGS]
    cmd += shlex.split(args.openssl_args)
    r = dict.fromkeys(FIELDS, "")
    r.update(source="tls", target="%s:%s" % (host, port), client=mode, notes=[])
    try:
        out = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True, timeout=args.timeout)
        text = (out.stdout + out.stderr).decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        r.update(label="FAILED", notes=["timeout"])
        return r
    m = re.search(r"New, (\S+), Cipher is (\S+)", text)
    if not m or m.group(2) == "(NONE)":
        err = [l.strip() for l in text.splitlines() if re.search(r"alert|errno|error:|connect:", l)]
        msg = err[-1] if err else "no handshake"
        short = re.search(r"(?:ssl/tls )?alert [a-z _]+|connect:errno=\d+|[a-z ]*(?:failure|refused|unknown)[a-z ]*", msg, re.I)
        r.update(label="FAILED", notes=[(short.group(0).strip() if short else msg)[:90]])
        return r
    r["tls_version"] = m.group(1)
    g = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text) or \
        re.search(r"(?:Server|Peer) Temp Key:\s*(?:ECDH, )?([^,\n]+)", text)
    r["group"] = g.group(1).strip() if g else "-"
    s = re.search(r"^(?:Peer )?[Ss]ignature type:\s*(\S+)", text, re.M)
    r["peer_sig"] = s.group(1) if s else ""
    v = re.search(r"Verify return code:\s*(\d+) \(([^)]*)\)", text)
    r["verify"] = ("ok" if v.group(1) == "0" else "%s %s" % (v.group(1), v.group(2))) if v else ""
    chain = pem_certs(text.encode())
    if chain:
        c = parse_cert(chain[0])
        cr = row_from_cert(c, args.warn_days)
        for k in ("subject", "issuer", "key", "key_size", "sig", "not_after", "days_left", "sha256"):
            r[k] = cr[k]
        r["notes"] = cr["notes"] + ["chain %d" % len(chain)]
        if r["verify"] and r["verify"] != "ok":
            r["notes"].append("verify " + r["verify"])
        r["label"] = endpoint_label(group_family(r["group"]), cr["label"])
    else:
        r["label"] = "UNKNOWN"
    return r


# ---------------------------------------------------------------- output
TABLE = [("target", 30), ("subject", 18), ("key", 23), ("sig", 23), ("days_left", 5),
         ("group", 15), ("label", 9), ("notes", 0)]   # width 0 = no limit (last column)


def print_table(rows):
    head = {"days_left": "DAYS"}
    print("  ".join(head.get(k, k.upper()).ljust(w) for k, w in TABLE))
    print("  ".join("-" * (w or 5) for _, w in TABLE))
    for r in rows:
        cells = []
        for k, w in TABLE:
            v = r.get(k, "")
            v = ", ".join(v) if isinstance(v, list) else str(v)
            if k == "target" and r.get("client"):
                v += " [%s]" % r["client"]
            cells.append(v if not w else (v[:w - 1] + "~") if len(v) > w else v.ljust(w))
        print("  ".join(cells).rstrip())
    counts = {}
    for r in rows:
        counts[r["label"]] = counts.get(r["label"], 0) + 1
    print("\nSummary: %d rows  " % len(rows) + "  ".join("%s=%d" % kv for kv in sorted(counts.items())))


def openssl_version():
    try:
        return subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip()
    except OSError:
        return "openssl not found"


def main():
    ap = argparse.ArgumentParser(description="PQC lab crypto inventory: cert files + TLS endpoints.")
    ap.add_argument("paths", nargs="*", help="cert files or folders to scan (*.crt *.pem *.cer *.der)")
    ap.add_argument("--host", action="append", default=[], help="TLS endpoint host[:port] (repeatable)")
    ap.add_argument("--hosts-file", help="file with one host[:port] per line (# comments allowed)")
    ap.add_argument("--legacy", action="store_true",
                    help="probe each host a second time as a classical-only client (no ML-KEM, no ML-DSA)")
    ap.add_argument("--cafile", help="lab CA roots to trust in addition to the system CA bundle (e.g. both-roots.crt)")
    ap.add_argument("--openssl-args", default="", help='extra s_client args, e.g. "-provider default -provider hybrid"')
    ap.add_argument("--all", action="store_true", help="list every copy of a cert (default: one row per cert)")
    ap.add_argument("--warn-days", type=int, default=30, help="flag certs expiring within N days (30)")
    ap.add_argument("--timeout", type=int, default=15, help="seconds per TLS probe (15)")
    ap.add_argument("--csv", help="write CSV here")
    ap.add_argument("--json", help="write JSON here")
    ap.add_argument("--fail-on", default="", help="exit 3 if any row has one of these labels, e.g. CLASSICAL,FAILED")
    args = ap.parse_args()

    hosts = list(args.host)
    if args.hosts_file:
        for line in open(os.path.expanduser(args.hosts_file)):
            line = line.split("#")[0].strip()
            if line:
                hosts.append(line)
    if not args.paths and not hosts:
        ap.error("give at least one path or --host")

    if args.cafile:
        # s_client -CAfile replaces the default CA file, so public sites would fail
        # to verify. Trust the system bundle plus the lab roots, in a temp file.
        import tempfile, atexit
        lab = open(os.path.expanduser(args.cafile), "rb").read()
        system = b""
        for f in ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"):
            if os.path.exists(f):
                system = open(f, "rb").read()
                break
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".pem")
        tmp.write(system + b"\n" + lab)
        tmp.close()
        atexit.register(os.unlink, tmp.name)
        args.cafile = tmp.name

    rows = scan_paths(args.paths, args.warn_days, not args.all)
    for h in hosts:
        rows.append(probe(h, "pq", args))
        if args.legacy:
            rows.append(probe(h, "legacy", args))

    print_table(rows)
    flat = [dict(r, notes="; ".join(r["notes"])) for r in rows]
    if args.csv:
        with open(args.csv, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=FIELDS)
            w.writeheader()
            w.writerows(flat)
        print("CSV:  " + args.csv)
    if args.json:
        with open(args.json, "w") as fh:
            json.dump({"generated": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
                       "openssl": openssl_version(), "rows": flat}, fh, indent=2)
        print("JSON: " + args.json)
    bad = {x.strip().upper() for x in args.fail_on.split(",") if x.strip()}
    if bad and any(r["label"] in bad for r in rows):
        sys.exit(3)


if __name__ == "__main__":
    main()
