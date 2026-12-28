#!/usr/bin/env python3
"""Makes documents/trust/rs.json from Serbia's official trusted list (ETSI TS 119 612).

Run it when the ministry publishes a new list, at least every six months:
    curl -fLO https://www.mit.gov.rs/TrustedList/TSL-RS.xml
    python3 -I scripts/update-trusted-list.py TSL-RS.xml

openssl has to be installed: a list whose own signature is wrong is refused.
"""
import base64
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import datetime

NS = {"t": "http://uri.etsi.org/02231/v2#", "d": "http://www.w3.org/2000/09/xmldsig#"}
KINDS = {"CA/QC": "issuer", "TSA/QTST": "time"}
OUT = pathlib.Path(__file__).resolve().parent.parent / "documents/trust/rs.json"


def seconds(text):
    return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())


def element(text, name):
    """An element as it is written in the file."""
    return re.search(rf"<ds:{name}[ >].*?</ds:{name}>", text, re.S).group(0)


def check_signature(text, root):
    """Refuses a list that isn't as its signer left it. Who signed it is
    printed: compare the fingerprint with the ones the ministry publishes at
    https://www.mit.gov.rs/TrustedList/sr/ or, when those are behind, with the
    certificates the European Commission lists for Serbia's list in
    https://ec.europa.eu/tools/lotl/mra/ades-lotl.xml
    """
    sig = root.find("d:Signature", NS)
    whole = next(r for r in sig.iterfind("d:SignedInfo/d:Reference", NS) if r.get("URI") == "")
    hashes = {"http://www.w3.org/2001/04/xmlenc#sha512": "sha512", "http://www.w3.org/2001/04/xmlenc#sha256": "sha256"}
    # Python's canonical form is the same as exclusive C14N 1.0 for files without
    # names inside values, as this one; anything else fails the check below.
    plain = ET.canonicalize(text, exclude_tags=["{%s}Signature" % NS["d"]])
    digest = hashlib.new(hashes[whole.find("d:DigestMethod", NS).get("Algorithm")], plain.encode()).digest()
    if digest != base64.b64decode(whole.findtext("d:DigestValue", None, NS)):
        sys.exit("The list was changed after it was signed.")
    method = sig.find("d:SignedInfo/d:SignatureMethod", NS).get("Algorithm")
    name = re.fullmatch(r"http://www.w3.org/2001/04/xmldsig-more#rsa-(sha256|sha512)", method).group(1)
    signed = ET.canonicalize(element(text, "SignedInfo").replace(">", f' xmlns:ds="{NS["d"]}">', 1))
    with tempfile.TemporaryDirectory() as folder:
        folder = pathlib.Path(folder)
        (folder / "cert").write_bytes(base64.b64decode(sig.findtext("d:KeyInfo/d:X509Data/d:X509Certificate", None, NS)))
        (folder / "signature").write_bytes(base64.b64decode(sig.findtext("d:SignatureValue", None, NS)))
        (folder / "signed").write_text(signed)
        run = lambda *a: subprocess.run(["openssl", *a], check=True, capture_output=True, text=True, cwd=folder).stdout
        (folder / "key").write_text(run("x509", "-inform", "der", "-in", "cert", "-noout", "-pubkey"))
        run("dgst", f"-{name}", "-verify", "key", "-signature", "signature", "signed")
        print("Signed by:\n" + run("x509", "-inform", "der", "-in", "cert", "-noout", "-subject", "-enddate", "-fingerprint", "-sha256"))


def main():
    path = sys.argv[1]
    text = pathlib.Path(path).read_text(encoding="utf-8")
    root = ET.fromstring(text)
    check_signature(text, root)
    services = []
    for provider in root.iterfind(".//t:TrustServiceProvider", NS):
        names = provider.findall("t:TSPInformation/t:TSPName/t:Name", NS)
        lang = "{http://www.w3.org/XML/1998/namespace}lang"
        name = next((n for n in names if n.get(lang, "").startswith("sr")), names[0]).text.strip()
        for service in provider.iterfind(".//t:TSPService", NS):
            info = service.find("t:ServiceInformation", NS)
            kind = KINDS.get(info.findtext("t:ServiceTypeIdentifier", "", NS).split("/Svctype/")[-1])
            if not kind:
                continue
            past = service.findall("t:ServiceHistory/t:ServiceHistoryInstance", NS)
            # Since when it was, or was not, a qualified service.
            periods = sorted(
                [seconds(p.findtext("t:StatusStartingTime", None, NS)),
                 re.search(r"/(granted|undersupervision|accredited|supervisionincessation)$", p.findtext("t:ServiceStatus", "", NS)) is not None]
                for p in [info, *past]
            )
            for cert in dict.fromkeys(re.sub(r"\s", "", c.text) for c in info.iterfind(".//t:X509Certificate", NS)):
                services.append({"kind": kind, "provider": name, "periods": periods, "cert": cert})
    scheme = root.find("t:SchemeInformation", NS)
    result = {
        "number": int(scheme.findtext("t:TSLSequenceNumber", None, NS)),
        "issued": seconds(scheme.findtext("t:ListIssueDateTime", None, NS)),
        "next": seconds(scheme.findtext("t:NextUpdate/t:dateTime", None, NS)),
        "services": services,
    }
    OUT.write_text(json.dumps(result, ensure_ascii=False, indent=0) + "\n")
    print(f"List {result['number']}: {len(services)} services in {OUT}")


main()
