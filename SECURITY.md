# Sicherheitsrichtlinie

## Unterstützte Versionen

Sicherheitsupdates gibt es für die jeweils neueste Version. Installationen aktualisieren sich über den eingebauten, signaturgeprüften Update-Service.

## Sicherheitslücke melden

Bitte **keine öffentlichen Issues** für Sicherheitslücken anlegen.

Melde Funde vertraulich über **GitHub → Security → „Report a vulnerability“** (Private Vulnerability Reporting): <https://github.com/Infactionfreddy/wp-firewall/security/advisories/new> Hilfreich sind:

- betroffene Version und Konfiguration
- Schritte zur Reproduktion bzw. Proof of Concept
- Einschätzung der Auswirkung

Du erhältst innerhalb von 7 Tagen eine erste Rückmeldung. Nach dem Fix wird ein Security Advisory veröffentlicht; auf Wunsch mit Nennung.

## Lieferkette

- Release-Pakete werden in GitHub Actions gebaut, mit **Ed25519** signiert (`*.zip.sig`) und mit **Sigstore-Build-Provenance** versehen.
- Das Plugin installiert nur Pakete, deren Signatur zu einem im Plugin hinterlegten öffentlichen Schlüssel passt.
- Alle GitHub Actions sind auf Commit-SHAs gepinnt; Dependabot hält sie aktuell.
- Automatische Prüfungen: Semgrep, CodeQL, gitleaks, PHPCS-Security, PHPStan, projektspezifische Sicherheitsregeln, OpenSSF Scorecard, wöchentlicher Scan.
