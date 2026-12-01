<?php
require __DIR__ . '/bootstrap.php';
use FGShield\Crypto; use FGShield\Passkeys; use FGShield\Cbor; use FGShield\Webauthn;

define( 'ARRAY_A', 'ARRAY_A' );
$GLOBALS['__meta'] = array(); $GLOBALS['__tr'] = array();
function get_user_meta( $u, $k, $s = false ) { return $GLOBALS['__meta'][ $u ][ $k ] ?? ''; }
function update_user_meta( $u, $k, $v ) { $GLOBALS['__meta'][ $u ][ $k ] = $v; }
function delete_user_meta( $u, $k ) { unset( $GLOBALS['__meta'][ $u ][ $k ] ); }
function set_transient( $k, $v ) { $GLOBALS['__tr'][ $k ] = $v; }
function get_transient( $k ) { return $GLOBALS['__tr'][ $k ] ?? false; }
function admin_url( $p = '' ) { return 'https://shop.example.de/wp-admin/' . $p; }
function get_bloginfo() { return 'Royals Shop'; }
function wp_specialchars_decode( $s ) { return $s; }
function wp_date( $f ) { return date( $f ); }
function is_wp_error( $x ) { return $x instanceof WP_Error; }
class WP_Error { public $m; function __construct( $c = '', $m = '' ) { $this->m = $m; } function get_error_message() { return $this->m; } }

// Fake-$wpdb für die Passkey-Tabelle.
class FakeDB {
	public $prefix = 'wp_'; public $rows = array(); public $insert_id = 0;
	function prepare( $q, ...$a ) { if ( isset( $a[0] ) && is_array( $a[0] ) ) { $a = $a[0]; } $this->last = $a; return $q; }
	function get_row( $q ) { foreach ( $this->rows as $r ) { if ( $r['credential_hash'] === $this->last[0] ) { return $r; } } return null; }
	function get_results( $q ) { return array_values( array_filter( $this->rows, fn( $r ) => $r['user_id'] == $this->last[0] ) ); }
	function get_var( $q ) { return count( $this->get_results( $q ) ); }
	function insert( $t, $d ) { if ( 'wp_fgs_log' === $t ) { return true; } $d['id'] = ++$this->insert_id; $this->rows[ $d['id'] ] = $d; return 1; }
	function update( $t, $d, $w ) { foreach ( $d as $k => $v ) { $this->rows[ $w['id'] ][ $k ] = $v; } }
	function suppress_errors() { return false; }
	public $claims = array();
	function query( $q ) {
		if ( false !== strpos( $q, 'INSERT IGNORE' ) ) {
			$k = $this->last[0];
			if ( isset( $this->claims[ $k ] ) ) { return 0; }
			$this->claims[ $k ] = true;
			return 1;
		}
		return 0;
	}
}
$GLOBALS['wpdb'] = new FakeDB();
$_SERVER['REQUEST_URI'] = '/'; $_SERVER['REMOTE_ADDR'] = '203.0.113.5';

// --- Minimaler CBOR-Encoder ---
function cb_head( $major, $len ) { if ( $len < 24 ) return chr( $major << 5 | $len ); if ( $len < 256 ) return chr( $major << 5 | 24 ) . chr( $len ); if ( $len < 65536 ) return chr( $major << 5 | 25 ) . pack( 'n', $len ); return chr( $major << 5 | 26 ) . pack( 'N', $len ); }
function cb( $v ) {
	if ( $v instanceof Bytes ) return cb_head( 2, strlen( $v->b ) ) . $v->b;
	if ( is_int( $v ) ) return $v >= 0 ? cb_head( 0, $v ) : cb_head( 1, -1 - $v );
	if ( is_string( $v ) ) return cb_head( 3, strlen( $v ) ) . $v;
	if ( is_array( $v ) ) { $o = cb_head( 5, count( $v ) ); foreach ( $v as $k => $x ) { $o .= cb( $k ) . cb( $x ); } return $o; }
}
class Bytes { public $b; function __construct( $b ) { $this->b = $b; } }
$b64 = fn( $x ) => Crypto::b64u_encode( $x );

// --- Simulierter Authenticator ---
class Authenticator {
	public $alg; public $priv; public $cose; public $cred; public $count = 0; public $handle;
	function __construct( $alg ) {
		$this->alg = $alg; $this->cred = random_bytes( 32 );
		if ( -7 === $alg ) {
			$k = openssl_pkey_new( array( 'curve_name' => 'prime256v1', 'private_key_type' => OPENSSL_KEYTYPE_EC ) );
			$d = openssl_pkey_get_details( $k ); $this->priv = $k;
			// OpenSSL lässt führende Null-Bytes weg (~1/64 der Schlüssel) – COSE verlangt genau 32 Byte.
			$this->cose = array( 1 => 2, 3 => -7, -1 => 1, -2 => new Bytes( str_pad( $d['ec']['x'], 32, "\0", STR_PAD_LEFT ) ), -3 => new Bytes( str_pad( $d['ec']['y'], 32, "\0", STR_PAD_LEFT ) ) );
		} elseif ( -8 === $alg ) {
			$kp = sodium_crypto_sign_keypair(); $this->priv = sodium_crypto_sign_secretkey( $kp );
			$this->cose = array( 1 => 1, 3 => -8, -1 => 6, -2 => new Bytes( sodium_crypto_sign_publickey( $kp ) ) );
		} else {
			$k = openssl_pkey_new( array( 'private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA ) );
			$d = openssl_pkey_get_details( $k ); $this->priv = $k;
			$this->cose = array( 1 => 3, 3 => -257, -1 => new Bytes( $d['rsa']['n'] ), -2 => new Bytes( $d['rsa']['e'] ) );
		}
	}
	function auth_data( $rp, $flags, $attested ) {
		$ad = hash( 'sha256', $rp, true ) . chr( $flags ) . pack( 'N', $this->count );
		if ( $attested ) { $ad .= str_repeat( "\xAA", 16 ) . pack( 'n', strlen( $this->cred ) ) . $this->cred . cb( $this->cose ); }
		return $ad;
	}
	function create( $opts, $origin = 'https://shop.example.de', $rp = null, $flags = 0x45 ) {
		$this->handle = $opts['user']['id'];
		$cd = json_encode( array( 'type' => 'webauthn.create', 'challenge' => $opts['challenge'], 'origin' => $origin, 'crossOrigin' => false ) );
		$att = cb( array( 'fmt' => 'none', 'attStmt' => array(), 'authData' => new Bytes( $this->auth_data( $rp ?? $opts['rp']['id'], $flags, true ) ) ) );
		return json_encode( array( 'id' => Crypto::b64u_encode( $this->cred ), 'rawId' => Crypto::b64u_encode( $this->cred ), 'type' => 'public-key', 'response' => array( 'clientDataJSON' => Crypto::b64u_encode( $cd ), 'attestationObject' => Crypto::b64u_encode( $att ), 'transports' => array( 'internal', 'hybrid', 'evil' ) ) ) );
	}
	function get( $opts, $origin = 'https://shop.example.de', $flags = 0x05, $tamper = false, $counter = null ) {
		$this->count = $counter ?? $this->count + 1;
		$cd = json_encode( array( 'type' => 'webauthn.get', 'challenge' => $opts['challenge'], 'origin' => $origin ) );
		$ad = $this->auth_data( $opts['rpId'], $flags, false );
		$msg = $ad . hash( 'sha256', $cd, true );
		if ( -8 === $this->alg ) { $sig = sodium_crypto_sign_detached( $msg, $this->priv ); } else { openssl_sign( $msg, $sig, $this->priv, OPENSSL_ALGO_SHA256 ); }
		if ( $tamper ) { $sig[10] = chr( ord( $sig[10] ) ^ 1 ); }
		return json_encode( array( 'id' => Crypto::b64u_encode( $this->cred ), 'rawId' => Crypto::b64u_encode( $this->cred ), 'type' => 'public-key', 'response' => array( 'clientDataJSON' => Crypto::b64u_encode( $cd ), 'authenticatorData' => Crypto::b64u_encode( $ad ), 'signature' => Crypto::b64u_encode( $sig ), 'userHandle' => $this->handle ) ) );
	}
}

class FakeUser { public $ID = 7; public $user_email = 'micha@example.de'; public $user_login = 'micha'; public $display_name = 'Micha'; }
$user = new FakeUser(); $pk = Passkeys::instance();

foreach ( array( -7 => 'ES256 (P-256)', -8 => 'EdDSA (Ed25519)', -257 => 'RS256 (RSA-2048)' ) as $alg => $label ) {
	echo "\n$label:\n";
	$a = new Authenticator( $alg );
	$opts = $pk->registration_options( $user );
	$res = $pk->verify_registration( 7, $a->create( $opts ), $opts['challenge'], 'iPhone' );
	check( is_int( $res ), 'Registrierung erfolgreich' . ( is_wp_error( $res ) ? ' – ' . $res->m : '' ) );
	$row = $GLOBALS['wpdb']->rows[ $res ] ?? array();
	check( ( $row['transports'] ?? '' ) === 'internal,hybrid', 'Transports gefiltert' );
	check( (int) ( $row['backup_eligible'] ?? 0 ) === 0, 'BE-Flag korrekt gelesen' );

	$o = $pk->assertion_options( 7 );
	check( 1 === count( $o['allowCredentials'] ) || $alg !== -7, 'allowCredentials enthält Passkey' );
	$r = $pk->verify_assertion( $a->get( $o ), $o['challenge'], 7 );
	check( 7 === $r, 'Anmeldung (2FA) erfolgreich' . ( is_wp_error( $r ) ? ' – ' . $r->m : '' ) );
	$o = $pk->assertion_options( null );
	check( 7 === $pk->verify_assertion( $a->get( $o ), $o['challenge'], null ), 'Passwortlose Anmeldung erfolgreich' );

	$o = $pk->assertion_options( null );
	check( is_wp_error( $pk->verify_assertion( $a->get( $o, 'https://shop.example.de', 0x05, true ), $o['challenge'] ) ), 'Manipulierte Signatur abgelehnt' );
	$o = $pk->assertion_options( null );
	check( is_wp_error( $pk->verify_assertion( $a->get( $o, 'https://evil-phish.de' ), $o['challenge'] ) ), 'Phishing-Origin abgelehnt' );
	$o = $pk->assertion_options( null );
	$sig1 = $a->get( $o );
	check( 7 === $pk->verify_assertion( $sig1, $o['challenge'] ), 'Erste Einlösung einer Challenge erfolgreich' );
	check( is_wp_error( $pk->verify_assertion( $a->get( $o, 'https://shop.example.de', 0x05, false, $a->count + 1 ), $o['challenge'] ) ), 'Zweite Einlösung derselben Challenge abgelehnt (auch mit gültiger Signatur)' );
	$o = $pk->assertion_options( null ); $o2 = $pk->assertion_options( null );
	check( is_wp_error( $pk->verify_assertion( $a->get( $o ), $o2['challenge'] ) ), 'Falsche/wiederverwendete Challenge abgelehnt' );
	$o = $pk->assertion_options( null );
	check( is_wp_error( $pk->verify_assertion( $a->get( $o, 'https://shop.example.de', 0x01 ), $o['challenge'] ) ), 'Fehlende Benutzerverifizierung (UV) abgelehnt' );
	$o = $pk->assertion_options( null );
	check( is_wp_error( $pk->verify_assertion( $a->get( $o, 'https://shop.example.de', 0x05, false, 1 ), $o['challenge'] ) ), 'Zurückgesetzter Zähler (Klon) abgelehnt' );
	$o = $pk->assertion_options( 99 );
	check( is_wp_error( $pk->verify_assertion( $a->get( $o, 'https://shop.example.de', 0x05, false, 100 ), $o['challenge'], 99 ) ), 'Passkey eines anderen Kontos abgelehnt' );
	$opts = $pk->registration_options( $user );
	check( is_wp_error( $pk->verify_registration( 7, $a->create( $opts ), $opts['challenge'] ) ), 'Doppelte Registrierung abgelehnt' );
}

echo "\nRegistrierungs-Angriffe:\n";
$a = new Authenticator( -7 );
$opts = $pk->registration_options( $user );
check( is_wp_error( $pk->verify_registration( 7, $a->create( $opts, 'https://evil.de' ), $opts['challenge'] ) ), 'Fremde Origin abgelehnt' );
$a = new Authenticator( -7 );
check( is_wp_error( $pk->verify_registration( 7, $a->create( $opts, 'https://shop.example.de', 'evil.de' ), $opts['challenge'] ) ), 'Fremde RP-ID abgelehnt' );
$a = new Authenticator( -7 );
check( is_wp_error( $pk->verify_registration( 7, $a->create( $opts, 'https://shop.example.de', null, 0x41 ), $opts['challenge'] ) ), 'Registrierung ohne UV abgelehnt' );
check( is_wp_error( $pk->verify_registration( 7, '{"type":"public-key","response":{"clientDataJSON":"x","attestationObject":"////"}}', $opts['challenge'] ) ), 'Kaputte Daten sauber abgelehnt' );

echo "\nCBOR-Robustheit:\n";
foreach ( array( "\xbf", "\x5a\xff\xff\xff\xff", str_repeat( "\x81", 40 ) . "\x00", "\xa1\x80\x00" ) as $i => $bad ) {
	try { Cbor::decode_all( $bad ); $ok = false; } catch ( UnexpectedValueException $e ) { $ok = true; }
	check( $ok, "Ungültiges CBOR #$i abgelehnt" );
}
check( Cbor::decode_all( "\xf9\x3c\x00" ) == 1.0, 'Half-Float 1.0' );
done();
