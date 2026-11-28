#!/usr/bin/env python3
# ARTEX static iOS (.ipa) analysis — the iOS counterpart of mobile-apk's
# apkscan.py. Offline and dependency-free (stdlib only): it unzips the IPA,
# reads Info.plist and the provisioning entitlements with plistlib, parses the
# Mach-O header in pure Python (PIE / encryption / arch), extracts printable
# strings from the binary, and runs the shared pattern rules over strings +
# plists + bundled web assets.
#
# Contract (matches apkscan.py so the agent treats both the same):
#   - secrets are reported masked, with file:line, never the raw value;
#   - output JSON: {app, findings[], endpoints[], meta:{tools, truncated}};
#   - findings carry id, title, severity, cwe, masvs, evidence, file, line.
#
#   python3 ipascan.py --ipa app.ipa --out ipascan.json
#   python3 ipascan.py --selftest
import argparse
import json
import os
import plistlib
import re
import struct
import sys
import tempfile
import zipfile

HIGH, MEDIUM, LOW, INFO = "high", "medium", "low", "info"


def _finding(fid, title, severity, cwe, masvs, evidence="", file="", line=0):
    return {"id": fid, "title": title, "severity": severity, "cwe": cwe,
            "masvs": masvs, "evidence": evidence, "file": file, "line": line}


def mask(value, keep=4):
    value = value.strip().strip("\"'")
    if len(value) <= keep:
        return "*" * len(value)
    return value[:keep] + "…" + "*" * min(6, len(value) - keep)


def _rx(p):
    return re.compile(p)


# Shared secret rules (same spellings as apkscan.py) + iOS-specific patterns.
CODE_RULES = [
    # Hardcoded secrets (CWE-798/321/522, MASVS-STORAGE/CRYPTO)
    ("secret-google-api", "Hardcoded Google API key", HIGH, "CWE-798", "MASVS-STORAGE-1",
     _rx(r"AIza[0-9A-Za-z\-_]{35}"), True),
    ("secret-aws-akid", "Hardcoded AWS access key id", HIGH, "CWE-798", "MASVS-STORAGE-1",
     _rx(r"AKIA[0-9A-Z]{16}"), True),
    ("secret-private-key", "Embedded private key", HIGH, "CWE-321", "MASVS-CRYPTO-1",
     _rx(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |)PRIVATE KEY-----"), True),
    ("secret-slack", "Hardcoded Slack token", HIGH, "CWE-798", "MASVS-STORAGE-1",
     _rx(r"xox[baprs]-[0-9A-Za-z-]{10,}"), True),
    ("secret-jwt", "Embedded JWT", MEDIUM, "CWE-522", "MASVS-STORAGE-1",
     _rx(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"), True),
    ("secret-assignment", "Hardcoded credential in source/strings", MEDIUM, "CWE-798", "MASVS-STORAGE-1",
     _rx(r"(?i)(?:password|passwd|secret|api[_-]?key|auth[_-]?token)\s*[:=]\s*[\"'][^\"']{6,}[\"']"), True),
    # Weak crypto — CommonCrypto / CryptoKit spellings (CWE-327/328/329/330)
    ("crypto-des", "Weak cipher (DES/3DES/RC4)", HIGH, "CWE-327", "MASVS-CRYPTO-2",
     _rx(r"kCCAlgorithm(?:DES|3DES|RC4)|CCCrypt\([^)]*kCCAlgorithmDES"), False),
    ("crypto-ecb", "Block cipher in ECB mode", HIGH, "CWE-327", "MASVS-CRYPTO-2",
     _rx(r"kCCOptionECBMode"), False),
    ("crypto-hash", "Weak hash (MD5/SHA-1)", MEDIUM, "CWE-328", "MASVS-CRYPTO-4",
     _rx(r"CC_MD5|CC_SHA1\b|Insecure\.(?:MD5|SHA1)"), False),
    ("crypto-weak-random", "Insecure PRNG (rand/arc4random_uniform misuse)", LOW, "CWE-330", "MASVS-CRYPTO-6",
     _rx(r"\b(?:srand|random)\(\)|\brand\(\)"), False),
    # TLS (CWE-295, MASVS-NETWORK)
    ("tls-allow-invalid", "TLS certificate validation disabled", HIGH, "CWE-295", "MASVS-NETWORK-3",
     _rx(r"allowInvalidCertificates\s*=\s*YES|setAllowsAnyHTTPSCertificate|kCFStreamSSLValidatesCertificateChain"), False),
    ("tls-trust-default", "Challenge trusts server unconditionally", HIGH, "CWE-295", "MASVS-NETWORK-3",
     _rx(r"serverTrust.{0,80}credentialForTrust|NSURLSessionAuthChallengeUseCredential.{0,60}serverTrust"), False),
    # WebView (CWE-749, MASVS-PLATFORM)
    ("webview-uiwebview", "Deprecated UIWebView in use", LOW, "CWE-749", "MASVS-PLATFORM-2",
     _rx(r"\bUIWebView\b"), False),
    ("webview-file-access", "WKWebView file/universal access enabled", MEDIUM, "CWE-749", "MASVS-PLATFORM-2",
     _rx(r"allowFileAccessFromFileURLs|allowUniversalAccessFromFileURLs"), False),
    ("webview-js-eval", "WebView evaluates dynamic JS from input", MEDIUM, "CWE-749", "MASVS-PLATFORM-2",
     _rx(r"stringByEvaluatingJavaScriptFromString\("), False),
    # Storage / logging / injection
    ("log-sensitive", "Sensitive data logged (NSLog/print)", LOW, "CWE-532", "MASVS-STORAGE-3",
     _rx(r"(?i)(?:NSLog|os_log|print)\([^)]*(?:password|token|secret|session)"), False),
    ("sql-concat", "SQL built by concatenation", MEDIUM, "CWE-89", "MASVS-CODE-8",
     _rx(r"(?:sqlite3_exec|executeQuery:)\s*[^;]*stringWithFormat|sqlite3_exec\([^)]*%@"), False),
    ("pasteboard-general", "Sensitive data to the general pasteboard", LOW, "CWE-200", "MASVS-STORAGE-2",
     _rx(r"UIPasteboard\s+generalPasteboard|UIPasteboard\.general"), False),
]

URL_RE = _rx(r"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+")
URL_IGNORE = _rx(r"(?:apple\.com|w3\.org|apache\.org|example\.com|github\.com"
                 r"|schemas\.|json\.org|openssl\.org|digicert\.com|verisign\.com)")


def scan_text(path, text, max_per_rule=20):
    findings, urls = [], set()
    for ln, line in enumerate(text.splitlines(), 1):
        for fid, title, sev, cwe, masvs, rx, is_secret in CODE_RULES:
            m = rx.search(line)
            if not m:
                continue
            raw = m.group(0)
            ev = mask(raw) if is_secret else raw.strip()[:160]
            findings.append(_finding(fid, title, sev, cwe, masvs, ev, path, ln))
        for um in URL_RE.finditer(line):
            u = um.group(0).rstrip('".,);')
            if not URL_IGNORE.search(u):
                urls.add(u)
    capped, counts = [], {}
    for f in findings:
        counts[f["id"]] = counts.get(f["id"], 0) + 1
        if counts[f["id"]] <= max_per_rule:
            capped.append(f)
    return capped, urls


# --- Mach-O (pure-Python, minimal) ------------------------------------------
MH_MAGIC_64, MH_CIGAM_64 = 0xFEEDFACF, 0xCFFAEDFE
MH_MAGIC_32, MH_CIGAM_32 = 0xFEEDFACE, 0xCEFAEDFE
FAT_MAGIC, FAT_CIGAM = 0xCAFEBABE, 0xBEBAFECA
MH_PIE = 0x200000
LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64 = 0x21, 0x2C


def _macho_slice(data):
    """Return (flags, cryptid|None) for the first thin Mach-O in data, or None."""
    if len(data) < 28:
        return None
    magic = struct.unpack(">I", data[:4])[0]
    off = 0
    if magic in (FAT_MAGIC, FAT_CIGAM):
        nfat = struct.unpack(">I", data[4:8])[0]
        if nfat:
            off = struct.unpack(">I", data[16:20])[0]  # first arch offset
        if off + 28 > len(data):
            return None
    hdr = data[off:off + 32]
    m = struct.unpack("<I", hdr[:4])[0]
    be = m in (MH_CIGAM_32, MH_CIGAM_64)
    e = ">" if be else "<"
    m = struct.unpack(e + "I", hdr[:4])[0]
    is64 = m in (MH_MAGIC_64, MH_CIGAM_64)
    if m not in (MH_MAGIC_32, MH_MAGIC_64, MH_CIGAM_32, MH_CIGAM_64):
        return None
    # mach_header: magic,cputype,cpusubtype,filetype,ncmds,sizeofcmds,flags[,reserved]
    ncmds = struct.unpack(e + "I", data[off + 16:off + 20])[0]
    flags = struct.unpack(e + "I", data[off + 24:off + 28])[0]
    cursor = off + (32 if is64 else 28)
    cryptid = None
    for _ in range(min(ncmds, 512)):
        if cursor + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack(e + "II", data[cursor:cursor + 8])
        if cmd in (LC_ENCRYPTION_INFO, LC_ENCRYPTION_INFO_64):
            # cmd,cmdsize,cryptoff,cryptsize,cryptid
            if cursor + 20 <= len(data):
                cryptid = struct.unpack(e + "I", data[cursor + 16:cursor + 20])[0]
        if cmdsize <= 0:
            break
        cursor += cmdsize
    return flags, cryptid


def extract_strings(data, minlen=5, cap=4_000_000):
    """Printable ASCII runs from a binary blob (bounded)."""
    out, cur = [], []
    for b in data[:cap]:
        if 32 <= b < 127:
            cur.append(chr(b))
        else:
            if len(cur) >= minlen:
                out.append("".join(cur))
            cur = []
    if len(cur) >= minlen:
        out.append("".join(cur))
    return "\n".join(out)


def _entitlements_from_mobileprovision(path):
    try:
        raw = open(path, "rb").read()
        m = re.search(rb"<\?xml.*?</plist>", raw, re.S)
        if not m:
            return {}
        outer = plistlib.loads(m.group(0))
        return outer.get("Entitlements", {}) or {}
    except Exception:
        return {}


def analyze(ipa, workdir):
    tools = {"plistlib": True, "macho": True}
    report = {"app": {}, "findings": [], "endpoints": [], "frameworks": [],
              "meta": {"tools": tools, "truncated": False}}
    try:
        with zipfile.ZipFile(ipa) as z:
            z.extractall(workdir)
    except Exception as e:
        report["meta"]["error"] = "unzip failed: %s" % e
        return report

    payload = os.path.join(workdir, "Payload")
    apps = [d for d in (os.path.join(payload, x) for x in os.listdir(payload))
            if os.path.isdir(d) and d.endswith(".app")] if os.path.isdir(payload) else []
    if not apps:
        report["meta"]["error"] = "no Payload/*.app in IPA"
        return report
    app_dir = apps[0]
    rel = lambda p: os.path.relpath(p, workdir)

    # --- Info.plist ---
    info_path = os.path.join(app_dir, "Info.plist")
    info = {}
    try:
        info = plistlib.load(open(info_path, "rb"))
    except Exception:
        tools["plistlib"] = False
    report["app"] = {
        "bundle_id": info.get("CFBundleIdentifier", ""),
        "name": info.get("CFBundleName") or info.get("CFBundleDisplayName", ""),
        "version": info.get("CFBundleShortVersionString", ""),
        "build": info.get("CFBundleVersion", ""),
        "min_os": info.get("MinimumOSVersion", ""),
        "executable": info.get("CFBundleExecutable", ""),
    }
    # ATS
    ats = info.get("NSAppTransportSecurity", {}) or {}
    if ats.get("NSAllowsArbitraryLoads") is True:
        report["findings"].append(_finding(
            "ats-arbitrary-loads", "ATS disabled (NSAllowsArbitraryLoads)", HIGH,
            "CWE-319", "MASVS-NETWORK-1", "NSAllowsArbitraryLoads=true", rel(info_path)))
    for dom, cfg in (ats.get("NSExceptionDomains", {}) or {}).items():
        if isinstance(cfg, dict) and (cfg.get("NSExceptionAllowsInsecureHTTPLoads") or
                                      cfg.get("NSThirdPartyExceptionAllowsInsecureHTTPLoads")):
            report["findings"].append(_finding(
                "ats-exception-http", "ATS exception allows cleartext for a domain", MEDIUM,
                "CWE-319", "MASVS-NETWORK-1", "insecure HTTP allowed: %s" % dom, rel(info_path)))
    # URL schemes (deep-link surface)
    schemes = []
    for t in info.get("CFBundleURLTypes", []) or []:
        schemes += t.get("CFBundleURLSchemes", []) or []
    if schemes:
        report["findings"].append(_finding(
            "url-schemes", "Custom URL scheme(s) — deep-link input surface", INFO,
            "CWE-939", "MASVS-PLATFORM-3", ", ".join(schemes[:10]), rel(info_path)))
    if info.get("UIFileSharingEnabled") is True:
        report["findings"].append(_finding(
            "file-sharing", "iTunes/Files file sharing enabled (Documents exposed)", MEDIUM,
            "CWE-200", "MASVS-STORAGE-2", "UIFileSharingEnabled=true", rel(info_path)))

    # --- entitlements (embedded.mobileprovision) ---
    prov = os.path.join(app_dir, "embedded.mobileprovision")
    if os.path.exists(prov):
        ent = _entitlements_from_mobileprovision(prov)
        if ent.get("get-task-allow") is True:
            report["findings"].append(_finding(
                "get-task-allow", "Debuggable build (get-task-allow=true)", MEDIUM,
                "CWE-489", "MASVS-RESILIENCE-4", "get-task-allow=true", rel(prov)))
        report["app"]["app_groups"] = ent.get("com.apple.security.application-groups", [])
        report["app"]["keychain_groups"] = ent.get("keychain-access-groups", [])

    # --- Mach-O protections + strings ---
    exe = report["app"].get("executable") or os.path.basename(app_dir)[:-4]
    exe_path = os.path.join(app_dir, exe)
    if os.path.exists(exe_path):
        data = open(exe_path, "rb").read()
        slc = _macho_slice(data)
        if slc:
            flags, cryptid = slc
            if not (flags & MH_PIE):
                report["findings"].append(_finding(
                    "macho-no-pie", "Binary not compiled as PIE (ASLR weakened)", LOW,
                    "CWE-1248", "MASVS-RESILIENCE-3", "MH_PIE flag absent", rel(exe_path)))
            if cryptid and cryptid != 0:
                report["findings"].append(_finding(
                    "macho-encrypted", "Binary is FairPlay-encrypted — full static needs a decrypted dump", INFO,
                    "CWE-693", "MASVS-RESILIENCE-9", "cryptid=%d" % cryptid, rel(exe_path)))
                report["meta"]["truncated"] = True
        else:
            tools["macho"] = False
        if "___stack_chk_fail" not in data.split(b"\x00")[0:0] and b"__stack_chk_guard" not in data:
            report["findings"].append(_finding(
                "macho-no-canary", "Stack canaries not detected (best-effort)", INFO,
                "CWE-121", "MASVS-RESILIENCE-3", "no __stack_chk_guard symbol", rel(exe_path)))
        strings = extract_strings(data)
        f, u = scan_text(rel(exe_path), strings)
        report["findings"] += f
        report["endpoints"] += sorted(u)

    # --- bundled plists + web assets ---
    for root, _dirs, files in os.walk(app_dir):
        for name in files:
            p = os.path.join(root, name)
            low = name.lower()
            try:
                if low.endswith(".plist"):
                    try:
                        txt = json.dumps(plistlib.load(open(p, "rb")), default=str)
                    except Exception:
                        txt = open(p, "r", errors="ignore").read()
                elif low.endswith((".js", ".html", ".json", ".strings", ".mobileconfig")):
                    txt = open(p, "r", errors="ignore").read()
                else:
                    continue
            except Exception:
                continue
            f, u = scan_text(rel(p), txt)
            report["findings"] += f
            report["endpoints"] += sorted(u)

    # frameworks inventory
    fw_dir = os.path.join(app_dir, "Frameworks")
    if os.path.isdir(fw_dir):
        report["frameworks"] = sorted(
            n for n in os.listdir(fw_dir) if n.endswith((".framework", ".dylib")))

    report["endpoints"] = sorted(set(report["endpoints"]))
    order = {HIGH: 0, MEDIUM: 1, LOW: 2, INFO: 3}
    report["findings"].sort(key=lambda f: order.get(f["severity"], 9))
    report["meta"]["counts"] = {
        "findings": len(report["findings"]),
        "endpoints": len(report["endpoints"]),
        "by_severity": {s: sum(1 for f in report["findings"] if f["severity"] == s)
                        for s in (HIGH, MEDIUM, LOW, INFO)},
    }
    return report


def selftest():
    ok = True
    sample = ("let apiKey = \"AIzaSyA1234567890123456789012345678901234\"\n"
              "CC_MD5(data, len, out)\n"
              "webView.configuration.preferences setValue:true "
              "forKey:@\"allowFileAccessFromFileURLs\"\n"
              "let u = \"http://api.internal.example.net/v1/login\"\n")
    findings, urls = scan_text("sample.swift", sample)
    ids = {f["id"] for f in findings}
    for want in ("secret-google-api", "crypto-hash", "webview-file-access"):
        if want not in ids:
            print("FAIL: rule did not fire:", want)
            ok = False
    for f in findings:
        if "AIzaSyA1234567890123456789012345678901234" in f["evidence"]:
            print("FAIL: secret leaked unmasked:", f["evidence"])
            ok = False
    # internal endpoint captured, apple noise ignored
    if not any("api.internal.example.net" in u for u in urls):
        print("FAIL: endpoint not captured")
        ok = False
    # Mach-O parser: a minimal 64-bit PIE header round-trips to flags with MH_PIE.
    hdr = struct.pack("<IiiIIII", MH_MAGIC_64, 0x0100000C, 0, 2, 0, 0, MH_PIE) + b"\x00" * 4
    slc = _macho_slice(hdr)
    if not slc or not (slc[0] & MH_PIE):
        print("FAIL: Mach-O header parse")
        ok = False
    print("selftest:", "PASS" if ok else "FAIL",
          "(%d findings, %d urls)" % (len(findings), len(urls)))
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description="ARTEX static iOS (.ipa) analysis")
    ap.add_argument("--ipa", help="path to the .ipa file")
    ap.add_argument("--out", help="write JSON report here (default: stdout)")
    ap.add_argument("--selftest", action="store_true", help="run built-in tests and exit")
    a = ap.parse_args()
    if a.selftest:
        sys.exit(selftest())
    if not a.ipa:
        ap.error("--ipa is required (or use --selftest)")
    with tempfile.TemporaryDirectory(prefix="ipascan-") as wd:
        report = analyze(a.ipa, wd)
    out = json.dumps(report, indent=2, ensure_ascii=False)
    if a.out:
        open(a.out, "w").write(out)
        print("wrote", a.out, "·", report["meta"].get("counts", {}))
    else:
        print(out)


if __name__ == "__main__":
    main()
