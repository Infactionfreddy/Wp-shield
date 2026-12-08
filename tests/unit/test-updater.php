<?php
require __DIR__ . '/bootstrap.php';
define( 'HOUR_IN_SECONDS_X', 1 );
function esc_url_raw( $u ) { return $u; }
use FGShield\Updater;

echo "Release-Auswertung:\n";
$base = 'https://github.com/Infactionfreddy/wp-firewall/releases/download/v1.2.3/';
$ok   = array( 'tag_name' => 'v1.2.3', 'html_url' => 'https://github.com/x', 'body' => "Requires PHP: 8.0\nTested up to: 6.8", 'assets' => array(
	array( 'name' => 'wp-firewall-1.2.3.zip', 'browser_download_url' => $base . 'wp-firewall-1.2.3.zip' ),
	array( 'name' => 'wp-firewall-1.2.3.zip.sig', 'browser_download_url' => $base . 'wp-firewall-1.2.3.zip.sig' ),
) );
$r = Updater::instance()->parse_release( $ok );
check( $r && '1.2.3' === $r['version'] && '8.0' === $r['requires_php'] && '6.8' === $r['tested'], 'Gültiges Release erkannt (Version, Anforderungen)' );
$no_sig = $ok; array_pop( $no_sig['assets'] );
check( null === Updater::instance()->parse_release( $no_sig ), 'Release ohne Signatur wird ignoriert' );
$foreign = $ok; $foreign['assets'][0]['browser_download_url'] = 'https://github.com/evil/wp-firewall/releases/download/v1.2.3/wp-firewall-1.2.3.zip';
check( null === Updater::instance()->parse_release( $foreign ), 'Asset aus fremdem Repo wird ignoriert' );
check( null === Updater::instance()->parse_release( array_merge( $ok, array( 'prerelease' => true ) ) ), 'Pre-Release wird ignoriert' );
$lower = $ok; foreach ( $lower['assets'] as &$a ) { $a['browser_download_url'] = strtolower( $a['browser_download_url'] ); } unset( $a );
check( null !== Updater::instance()->parse_release( $lower ), 'Repo-Name in anderer Schreibweise akzeptiert' );
check( ! Updater::is_own_download( 'https://github.com/Infactionfreddy/wp-firewall-evil/releases/download/x.zip' ), 'Ähnlich benanntes fremdes Repo abgelehnt' );
check( null === Updater::instance()->parse_release( array_merge( $ok, array( 'tag_name' => 'v1.2.3-beta' ) ) ), 'Ungültiges Versionsschema wird ignoriert' );

echo "\nSignaturprüfung:\n";
$kp   = sodium_crypto_sign_keypair();
$file = tempnam( sys_get_temp_dir(), 'fgs' );
file_put_contents( $file, random_bytes( 4096 ) );
$sig = base64_encode( sodium_crypto_sign_detached( file_get_contents( $file ), sodium_crypto_sign_secretkey( $kp ) ) );
add_filter( 'fgs_update_public_keys', function () use ( $kp ) { return array( base64_encode( sodium_crypto_sign_publickey( $kp ) ) ); } );
check( Updater::verify_file( $file, $sig ), 'Korrekte Signatur akzeptiert' );
file_put_contents( $file, 'x', FILE_APPEND );
check( ! Updater::verify_file( $file, $sig ), 'Verändertes Paket abgelehnt' );
check( ! Updater::verify_file( $file, '' ), 'Fehlende Signatur abgelehnt' );
check( ! Updater::verify_file( $file, base64_encode( random_bytes( 64 ) ) ), 'Fremde Signatur abgelehnt' );
$GLOBALS['__filters']['fgs_update_public_keys'] = array();
$k = Updater::PUBLIC_KEYS[0];
check( 32 === strlen( base64_decode( $k, true ) ), 'Eingebauter öffentlicher Schlüssel ist ein gültiger Ed25519-Key' );
unlink( $file );
done();
