<?php
// Benutzerart im Protokoll: Gast / Kunde / Admin, vor WordPress nur „angemeldet“ per Cookie.
require __DIR__ . '/bootstrap.php';
use FGShield\Log;

$fehler = 0;
function pruefe( $name, $ist, $soll ) {
	global $fehler;
	$ok = $ist === $soll;
	echo ( $ok ? 'OK   ' : 'FEHL ' ) . $name . ( $ok ? '' : " (ist '$ist', soll '$soll')" ) . "\n";
	$fehler += $ok ? 0 : 1;
}

$_COOKIE = array();
pruefe( 'ohne Anmeldung und ohne Cookie = Gast', Log::klasse( 0 ), 'gast' );
$_COOKIE = array( 'wordpress_logged_in_abc123' => 'x' );
pruefe( 'Login-Cookie, WordPress noch nicht geladen = angemeldet', Log::klasse( 0 ), 'angemeldet' );
$_COOKIE = array( 'wp-settings-1' => '1' );
pruefe( 'anderes Cookie = Gast', Log::klasse( 0 ), 'gast' );
pruefe( 'Benutzer ohne user_can (Loader) = angemeldet', Log::klasse( 5 ), 'angemeldet' );

if ( true ) { // bedingt, damit die Funktion erst ab hier existiert
	function user_can( $id, $cap ) { return 'manage_options' === $cap && 1 === $id; }
}
pruefe( 'Admin-ID mit manage_options = Admin', Log::klasse( 1 ), 'admin' );
pruefe( 'Kunden-ID = Kunde', Log::klasse( 7 ), 'kunde' );
pruefe( 'negative ID = Gast', Log::klasse( -3 ), 'gast' );

exit( $fehler ? 1 : 0 );
