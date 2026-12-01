# FG Shield – Firewall, 2FA & Passkeys für WordPress

[![CI](https://github.com/Infactionfreddy/Wp-shield/actions/workflows/ci.yml/badge.svg)](https://github.com/Infactionfreddy/Wp-shield/actions/workflows/ci.yml)
[![Security](https://github.com/Infactionfreddy/Wp-shield/actions/workflows/security.yml/badge.svg)](https://github.com/Infactionfreddy/Wp-shield/actions/workflows/security.yml)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Infactionfreddy/Wp-shield/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Infactionfreddy/Wp-shield)

Sicherheits-Plugin für WordPress und WooCommerce – ohne externe Dienste und ohne Laufzeit-Abhängigkeiten.

| Bereich | Funktionen |
|---|---|
| **Firewall** | 31 Regeln gegen SQL-Injection, XSS, Datei-Einbindung, Code-/Befehlsinjektion, Log4Shell, Deserialisierung, Angriffswerkzeuge und sensible Pfade · Lernmodus · Auto-Block · 404-Flut-Schutz · Rate-Limit · Sperrliste mit IPv4/IPv6-CIDR |
| **Login** | Brute-Force-Schutz mit Eskalation · einheitliche Fehlermeldungen · Schutz vor Benutzer-Enumeration · XML-RPC-Steuerung · Passwortrichtlinie |
| **2FA** | Passkeys · Authenticator-App (TOTP) · Code per E-Mail · Backup-Codes · gilt auch für den WooCommerce-Login · Pflicht je Rolle |
| **Passkeys** | Passwortlose Anmeldung (WebAuthn, ES256/EdDSA/RS256), Klon-Erkennung, phishing-resistent |
| **.htaccess** | Integritätsüberwachung · Schadmuster-Erkennung · Diff · Freigeben/Wiederherstellen mit automatischem Rollback · Härtungsblock |
| **Betrieb** | Audit-Log · Dashboard · Frühstart-Loader (MU) · Export/Import · signierte Updates über GitHub Releases |

## Installation

1. Neueste `fg-shield-x.y.z.zip` unter [Releases](https://github.com/Infactionfreddy/Wp-shield/releases) herunterladen.
2. In WordPress: *Plugins → Installieren → Plugin hochladen* → aktivieren.
3. *FG Shield → Übersicht*: Sicherheits-Checks durchgehen; hinter Cloudflare/Proxy die IP-Erkennung einstellen.
4. *Profil → Sicherheit*: Passkey hinzufügen und/oder Authenticator-App einrichten, Backup-Codes sichern.

Weitere Updates kommen automatisch über WordPress. Jedes Paket wird vor der Installation per Ed25519-Signatur geprüft.

## Notfall

```php
// wp-config.php
define( 'FGS_DISABLE_2FA', true );       // 2FA aussetzen
define( 'FGS_DISABLE_FIREWALL', true );  // Firewall aussetzen
define( 'FGS_DISABLE', true );           // Plugin komplett aussetzen
```

## Entwicklung & Prüfungen

| Workflow | Inhalt |
|---|---|
| `ci.yml` | PHP 7.4–8.4 Syntax + Unit-Tests (RFC-6238-Vektoren, WebAuthn-Simulation, Firewall-Angriffs-/Fehlalarm-Korpus, Signaturprüfung) · QR-Dekodierung · PHPCS-Security · PHPStan · E2E gegen WordPress + Apache + MariaDB + Chrome mit virtuellem Passkey |
| `security.yml` | Semgrep (OWASP, PHP, JS, Secrets) · CodeQL · gitleaks · projektspezifische Sicherheitsregeln · `composer audit` · Dependency Review · OpenSSF Scorecard · wöchentlich |
| `release.yml` | Tag `vX.Y.Z` → Tests → ZIP → Ed25519-Signatur → Build-Provenance → GitHub Release |

```bash
composer install
composer run security   # Projektregeln
composer run test       # Unit-Tests
composer run phpstan
```

## Lizenz

GPL-2.0-or-later · © FG Production
