<?php
// „Nur mit Passkey anmelden“: Passwort wird erst nach richtigem Passwort abgewiesen, mit Notausschalter und Auto-Rückfall.
require __DIR__ . '/bootstrap.php';
use FGShield\Passkeys;

$fehler = 0;
function pruefe( $name, $ist, $soll ) {
	global $fehler;
	$ok = $ist === $soll;
	echo ( $ok ? 'OK   ' : 'FEHL ' ) . $name . ( $ok ? '' : ' (ist ' . json_encode( $ist ) . ', soll ' . json_encode( $soll ) . ')' ) . "\n";
	$fehler += $ok ? 0 : 1;
}
class WP_User { public $ID; function __construct( $id ) { $this->ID = $id; } }
class WP_Error { public $code; function __construct( $c = '', $m = '' ) { $this->code = $c; } }
$GLOBALS['meta']   = array();
$GLOBALS['anzahl'] = array();
$GLOBALS['wpdb']   = new class {
	public $prefix = 'wp_';
	function prepare( $q, $id ) { return (int) $id; }
	function get_var( $uid ) { return $GLOBALS['anzahl'][ $uid ] ?? 0; }
};
function get_user_meta( $id, $k, $single = false ) { return $GLOBALS['meta'][ $id ][ $k ] ?? ''; }
function did_action( $h ) { return $GLOBALS['app_pw'] ?? false; }
$GLOBALS['app_pw'] = false;
$p = Passkeys::instance();

pruefe( 'Mindestzahl Passkeys ist 2', Passkeys::only_min(), 2 );
pruefe( 'ohne Einschaltung: Passwort ok', $p->block_password( new WP_User( 1 ), 'a', 'b' ) instanceof WP_User, true );
$GLOBALS['meta'][1][ Passkeys::META_ONLY ] = 1;
pruefe( 'eingeschaltet, aber 0 Passkeys: Rückfall auf Passwort', Passkeys::only_active( 1 ), false );
$GLOBALS['anzahl'][1] = 2;
pruefe( 'eingeschaltet mit 2 Passkeys: aktiv', Passkeys::only_active( 1 ), true );
$r = $p->block_password( new WP_User( 1 ), 'a', 'b' );
pruefe( 'Passwort-Anmeldung wird abgewiesen', $r instanceof WP_Error && 'fgs_passkey_only' === $r->code, true );
pruefe( 'anderes Konto bleibt unberührt', $p->block_password( new WP_User( 2 ), 'a', 'b' ) instanceof WP_User, true );
$e = new WP_Error( 'falsch' );
pruefe( 'falsches Passwort: Fehler bleibt unverändert (kein Hinweis auf Passkey-only)', $p->block_password( $e, 'a', 'b' ), $e );
$p->merke_anwendungspasswort( new WP_User( 2 ) );
pruefe( 'Multicall: Anwendungspasswort eines anderen Kontos schaltet Passkey-only nicht ab', $p->block_password( new WP_User( 1 ), 'a', 'b' ) instanceof WP_Error, true );
$p->merke_anwendungspasswort( new WP_User( 1 ) );
pruefe( 'Anwendungspasswort (REST) für dasselbe Konto bleibt erlaubt', $p->block_password( new WP_User( 1 ), 'a', 'b' ) instanceof WP_User, true );
Passkeys::$app_pw_users = array();
define( 'FGS_DISABLE_PASSKEY_ONLY', true );
pruefe( 'Notausschalter hebt es auf', Passkeys::only_active( 1 ), false );
exit( $fehler ? 1 : 0 );
