# Changelog

Alle relevanten Änderungen an FG Shield. Format nach [Keep a Changelog](https://keepachangelog.com/de/1.1.0/), Versionierung nach [SemVer](https://semver.org/lang/de/).

## [1.0.0] – 2026-12-01

### Neu
- Web Application Firewall mit 31 Regeln (SQLi, XSS, LFI/RFI, RCE, Log4Shell, Deserialisierung, Scanner, sensible Pfade), Lernmodus, Auto-Block, 404-Flut-Schutz, Rate-Limit.
- Proxy-/CDN-sichere IP-Erkennung; Loopback- und Server-IPs werden nie gesperrt.
- Brute-Force-Schutz mit Eskalation, Schutz vor Benutzer-Enumeration, XML-RPC-Steuerung.
- Zwei-Faktor-Anmeldung (Passkey, TOTP, E-Mail-Code, Backup-Codes) für wp-login.php und WooCommerce; Pflicht je Rolle mit Schonfrist.
- Passwortlose Anmeldung per Passkey (WebAuthn: ES256, EdDSA, RS256).
- .htaccess-Kontrolle: Referenzstand, Schadmuster-Erkennung, Diff, Freigabe, Wiederherstellung mit Loopback-Rollback, verwalteter Härtungsblock.
- Audit-Log mit CSV-Export, Dashboard mit Sicherheits-Checks, Frühstart-Loader, Export/Import.
- Update-Service über GitHub Releases mit Ed25519-Signaturprüfung.
