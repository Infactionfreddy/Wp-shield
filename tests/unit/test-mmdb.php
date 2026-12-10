<?php
/**
 * Test des MMDB-Lesers. Braucht eine Länder-Datenbank: FGS_TEST_MMDB=/Pfad/zur/datei.mmdb php tests/unit/test-mmdb.php
 * (Die Datei gehört nicht ins Repository; ohne sie wird übersprungen.)
 */
define( 'ABSPATH', __DIR__ );
require __DIR__ . '/../../includes/class-mmdb.php';
$datei = getenv( 'FGS_TEST_MMDB' );
if ( ! $datei || ! is_readable( $datei ) ) {
	echo "Übersprungen (FGS_TEST_MMDB nicht gesetzt)\n";
	exit( 0 );
}
$fehler = 0;
function pruefe( $name, $ist, $soll ) {
	global $fehler;
	$ok = $ist === $soll;
	echo ( $ok ? 'OK   ' : 'FAIL ' ) . $name . ( $ok ? '' : ' (ist ' . var_export( $ist, true ) . ')' ) . "\n";
	$fehler += $ok ? 0 : 1;
}
$m = new FGShield\Mmdb( $datei );
pruefe( 'Google DNS IPv4 = US', $m->country( '8.8.8.8' ), 'US' );
pruefe( 'Telekom-Adresse = DE', $m->country( '217.6.229.226' ), 'DE' );
pruefe( 'IPv6 gefunden (2a00:1450 = Google, Europa)', 1 === preg_match( '/^[A-Z]{2}$/', $m->country( '2a00:1450:4001:81b::200e' ) ), true );
pruefe( 'private IP = leer', $m->country( '10.0.0.1' ), '' );
pruefe( 'Müll = leer', $m->country( 'kein-ip' ), '' );
try {
	new FGShield\Mmdb( __FILE__ );
	pruefe( 'Nicht-MMDB-Datei wird abgelehnt', false, true );
} catch ( \RuntimeException $e ) {
	pruefe( 'Nicht-MMDB-Datei wird abgelehnt', true, true );
}
exit( $fehler ? 1 : 0 );
