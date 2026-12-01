# Sicherheitsvergleich mit vergleichbaren WordPress-Plugins

Stand: 2026-12-01 · geprüfte Version: FG Shield 1.0.0 → behoben in 1.0.1

Grundlage sind öffentlich dokumentierte Schwachstellen (Wordfence Intelligence, WPScan, Patchstack, NVD) in Sicherheits-, 2FA- und Passkey-Plugins. Für jede **Fehlerklasse** wurde geprüft, ob FG Shield denselben Fehler enthält. Jeder Punkt ist durch einen automatisierten Test abgesichert (Unit oder E2E gegen WordPress + Apache + MariaDB).

## Ergebnis

| # | Fehlerklasse | Beispiele aus anderen Plugins | FG Shield 1.0.0 | Maßnahme / Test |
|---|---|---|---|---|
| 1 | 2FA-Umgehung über fehlerhafte Fehlerbehandlung im Login-Pfad | Really Simple Security CVE-2024-10924, CVE-2026-8293 | nicht betroffen | Ergebnisse werden strikt auf `WP_Error` geprüft; E2E: Login-Cookie, das vor dem zweiten Faktor gesendet wurde, ist serverseitig wertlos |
| 2 | Gültige Sitzung vor dem zweiten Faktor | SiteGround Security CVE-2022-0992 | nicht betroffen | Sitzungs-Token wird sofort vernichtet; **neu:** Fallback beendet alle Sitzungen, falls das Token nicht ermittelbar ist |
| 3 | Brute-Force des zweiten Faktors, Limit an veränderbarem Merkmal | Theme My Login 2FA CVE-2023-6272, miniOrange (Sperre an Client-Kennung) | **betroffen (eingeschränkt)** – Limit nur pro IP und pro Anmeldevorgang | **Behoben:** kontoweites Limit (10/h, IP-unabhängig), Sperre der Code-Methoden, E-Mail an Inhaber; Passkey bleibt nutzbar. E2E: 10 Fehlcodes über 2 IPs |
| 4 | Doppelte Einlösung von Einmal-Codes / Challenges | (Race Conditions, allgemein) | **betroffen** – Prüfen und Verbrauchen nicht atomar | **Behoben:** atomares `claim()` (INSERT IGNORE) für TOTP-Zeitschritt, Backup-Code, E-Mail-Code, WebAuthn-Challenge. E2E: zwei parallele Anfragen → genau eine Anmeldung |
| 5 | Unvollständige Prüfung der WebAuthn-Antwort | WebAuthn Provider for Two Factor CVE-2026-11883, Biometric Login for WooCommerce, WP 2FA < 4.1.0 (Passkey-Provider) | nicht betroffen | Signatur, Origin, RP-ID, UP/UV, Challenge, Zähler, Kontozuordnung werden immer geprüft; Unit-Tests mit simuliertem Authenticator (ES256/EdDSA/RS256) inkl. Manipulation, Phishing-Origin, Klon |
| 6 | Fehlende Rechteprüfung / IDOR bei Faktoren | Secure Passkeys CVE-2025-10305, WP 2FA (fremde 2FA deaktivieren), WP 2FA CVE-2022-44595 | nicht betroffen | Alle AJAX-Aktionen: Nonce + `edit_user` + Passwortbestätigung; CI-Regel prüft jeden Handler automatisch |
| 7 | Aktivierung eines Faktors ohne Nachweis | WP 2FA CVE-2026-12988 (E-Mail bei Einrichtung nicht verifiziert) | **betroffen** – E-Mail-Code ohne Bestätigung aktivierbar | **Behoben:** Aktivierung nur mit zugeschicktem Code. E2E-Test |
| 8 | IP-Spoofing über `X-Forwarded-For` | Limit Login Attempts CVE-2020-35590, Defender CVE-2024-25595, AIOS CVE-2022-4097, WP Cerber CVE-2022-4100 | nicht betroffen | Header nur von eingetragenen Proxys; Auswertung von rechts; E2E-Test |
| 9 | Stored XSS über geloggte Header / Parameter | Shield CVE-2023-0992, WP Activity Log CVE-2023-50905, AIOS CVE-2026-8438, WP Cerber CVE-2022-4712 | nicht betroffen | Jede Ausgabe im Admin escaped; CSV-Export gegen Formel-Injektion geschützt |
| 10 | Klartext-Passwörter im Protokoll | AIOS 5.1.9 | nicht betroffen | Passwortfelder werden von der Firewall nie geprüft oder geloggt (Unit-Test) |
| 11 | CSRF auf sicherheitsrelevante Aktionen | AIOS CVE-2024-30468, WP 2FA CVE-2023-6520 | nicht betroffen | Nonce + Capability in jedem Handler; CI-Regel |
| 12 | WAF-Umgehung durch Parsing-Unterschiede | WAFFLED-Studie (ModSecurity, Cloudflare, AWS …) | weitgehend nicht betroffen (gleicher Parser wie WordPress) | – |
| 13 | WAF-Umgehung durch Polsterung, Verschachtelung, große oder chunked Bodies | allgemeine WAF-Bypass-Technik | **betroffen** – Werte > 16 KB, > 1000 Parameter, Tiefe > 8, JSON > 1 MB, Bodies ohne Content-Length nur teilweise oder gar nicht geprüft | **Behoben:** vollständige Prüfung in überlappenden Blöcken, Überlauf-Feld statt Abschneiden, Body-Lesen unabhängig von Content-Length, > 8 MB blockiert, Regex-Fehler blockieren (fail closed), Event-Handler-Erkennung als linearer, browser-naher Tag-Parser (Anführungszeichen, lange Attribute). Unit- und E2E-Tests |
| 14 | Umgehung von Ausnahmen per Pfad-Tricks | AIOS CVE-2023-52147 (URL-Encoding) | **betroffen** – Präfixvergleich auf Roh-URI | **Behoben:** Pfadnormalisierung (Dekodierung, `..`, `//`) vor dem Vergleich. E2E mit `/wc-api/%2e%2e/` |
| 15 | Upload ausführbarer Dateien | zahlreiche Plugin-Upload-Lücken | nicht geprüft | **Neu:** Regel FILE-001 prüft Dateinamen von Uploads (auch Doppelendungen) |
| 16 | Vertrauenswürdige Geräte nach Passwortänderung | (Best Practice) | **betroffen** | **Behoben:** Widerruf bei jeder Passwortänderung (`wp_set_password`, Profil/REST über `profile_update`, „Passwort vergessen“). E2E-Tests für beide Wege |
| 17 | Füll-Angriffe auf Protokolltabellen | (DoS) | **betroffen** | **Behoben:** Obergrenze 200 000 Einträge (Filter `fgs_log_max_rows`) |
| 18 | Manipulierte Update-Pakete | (Lieferkette) | – | Ed25519-Signaturprüfung vor Installation; Unit- und Integrationstest mit manipuliertem Paket |

## Code-Review

Das automatische Copilot-Review des Pull Requests fand drei Lücken in den ersten Fixes (Event-Handler hinter langem Attribut, Chunked-Bodies ohne Content-Length, Passwortänderung über das Profil). Alle drei sind behoben und durch Tests abgedeckt; zusätzlich wurde die Umgehung per „>“ in Attributwerten geschlossen.

## Bewusst nicht umgesetzt / Restrisiken

- **Benutzer-Enumeration über „Passwort vergessen“**: WordPress-Kern und WooCommerce melden unbekannte Konten. Ein Eingriff würde das Kernverhalten verändern; geringes Risiko.
- **Konten ohne eingerichtete 2FA während der Schonfrist** sind nur durch das Passwort geschützt (wie bei allen vergleichbaren Plugins). Empfehlung: Pflicht-2FA früh einrichten.
- **Anwendungspasswörter** umgehen 2FA by Design (WordPress-Kern); abschaltbar unter *Anmeldung & 2FA*.

## Quellen

- Really Simple Security CVE-2024-10924: https://www.wordfence.com/blog/2024/11/really-simple-security-vulnerability/
- SiteGround Security CVE-2022-0992: https://www.wordfence.com/blog/2022/04/critical-authentication-bypass-vulnerability-patched-in-siteground-security-plugin/
- Theme My Login 2FA CVE-2023-6272: https://wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/tml-2fa
- miniOrange 2FA (Sperre an Client-Kennung): https://wpscan.com/vulnerability/e1e57673-18cb-4157-9d58-547af7101b04/
- WebAuthn Provider for Two Factor CVE-2026-11883: https://nvd.nist.gov/vuln/detail/CVE-2026-11883
- WP 2FA < 4.1.0 (Passkey-Provider): https://wpscan.com/vulnerability/a8d697c9-6de4-4a28-be9e-7d42abcb6c7e/
- WP 2FA CVE-2026-12988: https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/wp-2fa/wp-2fa-3111-authenticated-subscriber-account-takeover
- Secure Passkeys CVE-2025-10305: https://nvd.nist.gov/vuln/detail/CVE-2025-10305
- Limit Login Attempts Reloaded CVE-2020-35590: https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/limit-login-attempts-reloaded/limit-login-attempts-reloaded-2173-login-rate-limiting-bypass
- Defender Security CVE-2024-25595: https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/defender-security/defender-security-441-ip-address-spoofing
- Shield Security CVE-2023-0992: https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/wp-simple-firewall/shield-security-17017-unauthenticated-stored-cross-site-scripting
- AIOS Klartext-Passwörter: https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/all-in-one-wp-security-and-firewall/all-in-one-wp-security-519-plaintext-storage-of-credentials
- AIOS CVE-2026-8438: https://www.wordfence.com/threat-intel/vulnerabilities/wordpress-plugins/all-in-one-wp-security-and-firewall/all-in-one-security-aios-547-unauthenticated-stored-cross-site-scripting-via-rest-api-request-path
- WAFFLED (WAF-Bypass durch Parsing-Unterschiede): https://arxiv.org/abs/2503.10846v1
