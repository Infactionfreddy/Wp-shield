"""Prüft, dass der lokale QR-Generator (assets/js/qrcode.js) dekodierbare Codes erzeugt."""
import json, os, subprocess, sys
import numpy as np, cv2

HERE = os.path.dirname(os.path.abspath(__file__))
texts = [
    "otpauth://totp/Potsdam%20Royals%20Shop:micha%40example.de?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Potsdam%20Royals%20Shop&algorithm=SHA1&digits=6&period=30",
    "hello", "ÄÖÜ äöü ß – Umlaute", "x" * 150, "y" * 300,
]
mats = json.loads(subprocess.check_output(["node", os.path.join(HERE, "qr-dump.js"), json.dumps(texts)]))
det, fails = cv2.QRCodeDetector(), 0
for t, m in zip(texts, mats):
    a = np.array(m, dtype=np.uint8)
    img = cv2.resize(np.pad((1 - a) * 255, 4, constant_values=255).astype(np.uint8), None, fx=8, fy=8, interpolation=cv2.INTER_NEAREST)
    val, _, _ = det.detectAndDecode(img)
    ok = val == t
    fails += not ok
    print(("  ok   " if ok else "  FAIL ") + f"Version {(a.shape[0]-17)//4:2d}: {t[:50]}")
print("Alle QR-Tests bestanden" if not fails else f"{fails} FEHLER")
sys.exit(1 if fails else 0)
