<?php
/**
 * Umstieg FG Shield -> WP Firewall & Anmeldeschutz: Reihenfolge, Abbruch, Einstellungen, Firewall in jedem Zustand.
 * Läuft ohne WordPress; die nötigen WP-Funktionen sind unten nachgebaut. Aufruf: php tests/unit/test-umstieg.php
 */
// ---- Elternprozess -------------------------------------------------------------------------------------------
$wurzel = sys_get_temp_dir() . '/fgs-umstieg-' . getmypid();
define( 'ABSPATH', $wurzel . '/wp/' );
define( 'WP_PLUGIN_DIR', $wurzel . '/plugins' );
define( 'WPMU_PLUGIN_DIR', $wurzel . '/mu' );
define( 'WP_FIREWALL_DATEI', WP_PLUGIN_DIR . '/wp-firewall/wp-firewall.php' );
$repo = dirname( __DIR__, 2 );

$GLOBALS['__fail']    = 0;
$GLOBALS['__options'] = array();
$GLOBALS['__actions'] = array();
function check( $cond, $label ) {
	echo ( $cond ? '  ok   ' : '  FAIL ' ) . $label . "\n";
	if ( ! $cond ) { $GLOBALS['__fail']++; }
}
function done() { echo $GLOBALS['__fail'] ? "\n{$GLOBALS['__fail']} FEHLER\n" : "\nAlle Tests bestanden\n"; exit( $GLOBALS['__fail'] ? 1 : 0 ); }

function get_option( $k, $d = false ) { return $GLOBALS['__options'][ $k ] ?? $d; }
function update_option( $k, $v ) { $GLOBALS['__options'][ $k ] = $v; return true; }
function delete_option( $k ) { unset( $GLOBALS['__options'][ $k ] ); return true; }
function get_site_option( $k, $d = false ) { return get_option( $k, $d ); }
function update_site_option( $k, $v ) { return update_option( $k, $v ); }
function is_multisite() { return false; }
function current_user_can() { return $GLOBALS['__darf'] ?? true; }
function doing_action( $h ) { return ! empty( $GLOBALS['__doing'] ) && 'activate_wp-firewall/wp-firewall.php' === $h; }
function trailingslashit( $s ) { return rtrim( $s, '/' ) . '/'; }
function wp_mkdir_p( $d ) { return is_dir( $d ) || mkdir( $d, 0777, true ); }
function wp_delete_file( $f ) { @unlink( $f ); }
function esc_html( $s ) { return htmlspecialchars( $s ); }
function add_action( $h, $cb ) { $GLOBALS['__actions'][ $h ][] = $cb; }
function do_action( $h, ...$a ) { foreach ( $GLOBALS['__actions'][ $h ] ?? array() as $cb ) { $cb( ...$a ); } }

// Minimale WP-Verwaltungsfunktionen, die wp_plugin_uebernahme() braucht.
function wp_testdatei( $rel, $code ) { wp_mkdir_p( dirname( ABSPATH . $rel ) ); file_put_contents( ABSPATH . $rel, $code ); }
function rm_rf( $d ) {
	foreach ( is_dir( $d ) ? array_diff( scandir( $d ), array( '.', '..' ) ) : array() as $e ) {
		is_dir( "$d/$e" ) && ! is_link( "$d/$e" ) ? rm_rf( "$d/$e" ) : unlink( "$d/$e" );
	}
	is_dir( $d ) ? rmdir( $d ) : null;
}
function cp_r( $von, $nach ) {
	wp_mkdir_p( $nach );
	foreach ( array_diff( scandir( $von ), array( '.', '..', '.git', 'tests', 'dist' ) ) as $e ) {
		is_dir( "$von/$e" ) ? cp_r( "$von/$e", "$nach/$e" ) : copy( "$von/$e", "$nach/$e" );
	}
}
wp_testdatei(
	'wp-admin/includes/plugin.php',
	'<?php
function get_plugins( $d = "" ) { return is_dir( WP_PLUGIN_DIR . $d ) ? array( "fg-shield.php" => array() ) : array(); }
function is_plugin_active( $p ) { return in_array( $p, (array) get_option( "active_plugins", array() ), true ); }
function is_plugin_active_for_network() { return false; }
function deactivate_plugins( $p ) { $GLOBALS["__protokoll"][] = "deaktiviert_mit_hook"; update_option( "active_plugins", array_values( array_diff( get_option( "active_plugins" ), (array) $p ) ) ); }
'
);
wp_testdatei(
	'wp-admin/includes/file.php',
	'<?php
function WP_Filesystem() { $GLOBALS["wp_filesystem"] = new class { function wp_plugins_dir() { return WP_PLUGIN_DIR; } function delete( $p ) { rm_rf( $p ); return true; } }; return true; }
'
);

require $repo . '/includes/uebernahme.php';
require $repo . '/includes/umstieg.php';

// Der alte Loader von FG Shield 1.0.2, unverändert (Basename fest eingetragen).
define(
	'ALTER_LOADER',
	"<?php\ndefined( 'ABSPATH' ) || exit;\n( static function () {\n\t\$basename = 'fg-shield/fg-shield.php';\n\t\$file     = WP_PLUGIN_DIR . '/' . \$basename;\n\tif ( ! is_readable( \$file ) ) {\n\t\treturn;\n\t}\n\t\$active  = (array) get_option( 'active_plugins', array() );\n\t\$network = is_multisite() ? (array) get_site_option( 'active_sitewide_plugins', array() ) : array();\n\tif ( in_array( \$basename, \$active, true ) || isset( \$network[ \$basename ] ) ) {\n\t\tdefine( 'FGS_LOADER_FILE', \$file );\n\t\trequire_once \$file;\n\t}\n} )();\n"
);

/** Frische Umgebung: alter Stand (Plugin + Loader aktiv), neuer Ordner daneben und aktiviert. */
function neu_aufbauen( $repo ) {
	global $wurzel;
	$GLOBALS['wurzel'] = $wurzel;
	rm_rf( $wurzel . '/plugins' );
	rm_rf( $wurzel . '/mu' );
	$GLOBALS['__options']   = array();
	$GLOBALS['__actions']   = array();
	$GLOBALS['__protokoll'] = array();
	wp_mkdir_p( WPMU_PLUGIN_DIR );
	// Alte Kopie: eigener Ordner, lädt die echten Klassen, Wächter gegen doppeltes Laden wie das Original.
	wp_mkdir_p( WP_PLUGIN_DIR . '/fg-shield' );
	file_put_contents(
		WP_PLUGIN_DIR . '/fg-shield/fg-shield.php',
		"<?php\nif ( defined( 'FGS_VERSION' ) ) { return; }\ndefine( 'FGS_VERSION', '1.0.2' );\ndefine( 'FGS_FILE', __FILE__ );\ndefine( 'FGS_DIR', __DIR__ . '/' );\n"
		. "spl_autoload_register( static function ( \$c ) { if ( 0 === strpos( \$c, 'FGShield\\\\' ) ) { \$f = " . var_export( $repo, true ) . " . '/includes/class-' . strtolower( str_replace( '_', '-', substr( \$c, 9 ) ) ) . '.php'; if ( is_readable( \$f ) ) { require_once \$f; } } } );\n"
		. "FGShield\\Firewall::instance();\n"
	);
	file_put_contents( WP_PLUGIN_DIR . '/fg-shield/uninstall.php', "<?php\nfile_put_contents( " . var_export( $GLOBALS['wurzel'] . '/uninstall-lief', true ) . ", 'ja' );\n" );
	file_put_contents(
		WPMU_PLUGIN_DIR . '/fg-shield-loader.php',
		ALTER_LOADER
	);
	// Neue Kopie (echte Dateien des Repos).
	cp_r( $repo, WP_PLUGIN_DIR . '/wp-firewall' );
	@unlink( $GLOBALS['wurzel'] . '/uninstall-lief' );
	update_option( 'active_plugins', array( 'fg-shield/fg-shield.php', 'wp-firewall/wp-firewall.php' ) );
	update_option( 'fgs_settings', array( 'waf_mode' => 'protect', 'rate_limit_rpm' => 77 ) );
	$GLOBALS['__tabellen'] = array( 'wp_fgs_log', 'wp_fgs_blocklist' );
}

/** Greift die Firewall in diesem Zustand? Neuer Prozess, wie bei einer echten Anfrage. */
function firewall_status() {
	global $wurzel;
	file_put_contents( $wurzel . '/aktiv.json', json_encode( array_values( get_option( 'active_plugins', array() ) ) ) );
	return trim( (string) shell_exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __DIR__ . '/umstieg-kind.php' ) . ' ' . escapeshellarg( $wurzel ) . ' 2>&1' ) );
}

wp_mkdir_p( $wurzel );

echo "Reihenfolge der Schritte:\n";
function test_reihenfolge( $repo ) {
	neu_aufbauen( $repo );
	$folge = array();
	add_action( 'wp_firewall_umstieg_schritt', static function ( $s ) use ( &$folge ) { $folge[] = $s; } );
	$ok = wp_firewall_umstieg();
	check( true === $ok, 'Umstieg meldet true' );
	check( array( 'loader_neu', 'deaktiviert', 'loader_alt_weg', 'ordner_weg' ) === $folge, 'Reihenfolge: loader_neu, deaktiviert, loader_alt_weg, ordner_weg (' . implode( ',', $folge ) . ')' );
	check( ! in_array( 'deaktiviert_mit_hook', $GLOBALS['__protokoll'], true ), 'alte Kopie ohne Deaktivierungs-Hook entfernt' );
	check( array( 'wp-firewall/wp-firewall.php' ) === array_values( get_option( 'active_plugins' ) ), 'active_plugins: nur noch die neue Kopie' );
	$l = (string) @file_get_contents( WPMU_PLUGIN_DIR . '/wp-firewall-loader.php' );
	check( false !== strpos( $l, "'wp-firewall/wp-firewall.php'" ) && false === strpos( $l, '__FGS_PLUGIN_BASENAME__' ), 'neuer Loader zeigt auf wp-firewall/wp-firewall.php' );
	check( ! file_exists( WPMU_PLUGIN_DIR . '/fg-shield-loader.php' ), 'alter Loader gelöscht' );
	check( ! is_dir( WP_PLUGIN_DIR . '/fg-shield' ), 'alter Ordner gelöscht' );
	check( 'BLOCK' === firewall_status(), 'Firewall nach dem Umstieg aktiv' );
	check( true === wp_firewall_umstieg(), 'zweiter Aufruf ist unschädlich (true)' );
}
test_reihenfolge( $repo );

echo "\nLoader schreiben scheitert:\n";
function test_loader_schreiben_scheitert_alt_bleibt( $repo ) {
	neu_aufbauen( $repo );
	update_option( 'active_plugins', array( 'fg-shield/fg-shield.php' ) );
	mkdir( WPMU_PLUGIN_DIR . '/wp-firewall-loader.php' ); // Ziel ist ein Ordner: Schreiben schlägt auch als root fehl
	$alt_loader = file_get_contents( WPMU_PLUGIN_DIR . '/fg-shield-loader.php' );
	$folge      = array();
	add_action( 'wp_firewall_umstieg_schritt', static function ( $s ) use ( &$folge ) { $folge[] = $s; } );
	$ok = wp_firewall_umstieg();
	check( false === $ok, 'Umstieg meldet false' );
	check( array() === $folge, 'kein weiterer Schritt ausgeführt' );
	check( $alt_loader === file_get_contents( WPMU_PLUGIN_DIR . '/fg-shield-loader.php' ), 'alter Loader unverändert' );
	check( is_file( WP_PLUGIN_DIR . '/fg-shield/fg-shield.php' ), 'alter Ordner unverändert' );
	check( array( 'fg-shield/fg-shield.php' ) === array_values( get_option( 'active_plugins' ) ), 'active_plugins unverändert' );
	check( ! empty( get_option( 'wp_firewall_umstieg_fehler' ) ), 'Admin-Hinweis vorgemerkt' );
	check( 'BLOCK' === firewall_status(), 'Firewall bleibt aktiv' );
	rmdir( WPMU_PLUGIN_DIR . '/wp-firewall-loader.php' );
}
test_loader_schreiben_scheitert_alt_bleibt( $repo );

echo "\nEinstellungen bleiben:\n";
function test_einstellungen_bleiben( $repo ) {
	global $wurzel;
	neu_aufbauen( $repo );
	$vorher = get_option( 'fgs_settings' );
	wp_firewall_umstieg();
	check( $vorher === get_option( 'fgs_settings' ), 'fgs_settings unverändert' );
	check( array( 'wp_fgs_log', 'wp_fgs_blocklist' ) === $GLOBALS['__tabellen'], 'Tabellen unverändert (kein Drop)' );
	check( ! file_exists( $wurzel . '/uninstall-lief' ), 'uninstall.php nicht ausgeführt (Marker nicht geschrieben)' );
	check( is_file( WP_PLUGIN_DIR . '/wp-firewall/uninstall.php' ), 'uninstall.php des neuen Plugins bleibt erhalten' );
}
test_einstellungen_bleiben( $repo );

echo "\nFirewall in jedem Zwischenzustand:\n";
function test_blockt_in_jedem_zustand( $repo ) {
	neu_aufbauen( $repo );
	check( 'BLOCK' === firewall_status(), 'Ausgangszustand (beide aktiv, alter Loader): geblockt' );
	$zustaende = array();
	add_action(
		'wp_firewall_umstieg_schritt',
		static function ( $s ) use ( &$zustaende ) { $zustaende[ $s ] = firewall_status(); }
	);
	wp_firewall_umstieg();
	foreach ( array( 'loader_neu', 'deaktiviert', 'loader_alt_weg', 'ordner_weg' ) as $s ) {
		check( 'BLOCK' === ( $zustaende[ $s ] ?? '?' ), "nach Schritt $s: geblockt (" . ( $zustaende[ $s ] ?? 'nicht erreicht' ) . ')' );
	}
	// Gegenprobe: ohne Loader und ohne aktives Plugin ist die Firewall wirklich aus - der Test kann also rot werden.
	update_option( 'active_plugins', array() );
	rm_rf( WPMU_PLUGIN_DIR );
	wp_mkdir_p( WPMU_PLUGIN_DIR );
	check( 'AUS' === firewall_status(), 'Gegenprobe: ohne Loader/Plugin meldet der Test AUS' );
}
test_blockt_in_jedem_zustand( $repo );

echo "\nAktivierung: Liste ohne Doppelte:\n";
function test_keine_doppelten_eintraege( $repo ) {
	neu_aufbauen( $repo );
	update_option( 'active_plugins', array( 'fg-shield/fg-shield.php' ) );
	$GLOBALS['__doing'] = true; // WordPress hängt das neue Plugin nach dem Hook selbst an
	wp_firewall_umstieg();
	check( array() === array_values( get_option( 'active_plugins' ) ), 'in der Aktivierung hängt der Umstieg das neue Plugin nicht selbst an' );
	$GLOBALS['__doing'] = false;
	neu_aufbauen( $repo );
	update_option( 'active_plugins', array( 'fg-shield/fg-shield.php', 'wp-firewall/wp-firewall.php', 'wp-firewall/wp-firewall.php' ) );
	wp_firewall_umstieg();
	check( array( 'wp-firewall/wp-firewall.php' ) === array_values( get_option( 'active_plugins' ) ), 'Liste ohne Doppelte' );
}
test_keine_doppelten_eintraege( $repo );

echo "\nAktivierung ohne Recht zum Löschen:\n";
function test_ohne_recht_aufraeumen( $repo ) {
	global $wurzel;
	neu_aufbauen( $repo );
	$GLOBALS['__darf'] = false;
	check( true === wp_firewall_umstieg(), 'Umstieg läuft durch' );
	check( is_dir( WP_PLUGIN_DIR . '/fg-shield' ), 'alter Ordner bleibt ohne Recht stehen' );
	check( ! is_file( WP_PLUGIN_DIR . '/fg-shield/uninstall.php' ), 'uninstall.php trotzdem entschärft' );
	check( ! file_exists( WPMU_PLUGIN_DIR . '/fg-shield-loader.php' ), 'alter Loader weg' );
	wp_firewall_aufraeumen();
	check( is_dir( WP_PLUGIN_DIR . '/fg-shield' ), 'Aufräumen ohne Recht tut nichts' );
	$GLOBALS['__darf'] = true;
	wp_firewall_aufraeumen();
	check( ! is_dir( WP_PLUGIN_DIR . '/fg-shield' ), 'Aufräumen mit Recht löscht den alten Ordner' );
	check( ! file_exists( $wurzel . '/uninstall-lief' ), 'uninstall.php nie ausgeführt' );
}
test_ohne_recht_aufraeumen( $repo );

rm_rf( $wurzel );
done();
