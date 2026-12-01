<?php
require __DIR__ . '/bootstrap.php';
use FGShield\Totp;
use FGShield\Crypto;

echo "RFC 6238 Testvektoren (SHA1, 8 Stellen):\n";
$secret = Totp::base32_encode( '12345678901234567890' );
$vectors = array( 59 => '94287082', 1111111109 => '07081804', 1111111111 => '14050471', 1234567890 => '89005924', 2000000000 => '69279037', 20000000000 => '65353130' );
foreach ( $vectors as $t => $exp ) {
	$got = Totp::code_at( $secret, intdiv( $t, 30 ), 'sha1', 8 );
	check( $got === $exp, "T=$t → $got (erwartet $exp)" );
}

echo "\nBase32:\n";
check( Totp::base32_encode( 'foobar' ) === 'MZXW6YTBOI', 'base32("foobar") = MZXW6YTBOI' );
check( Totp::base32_decode( 'MZXW6YTBOI' ) === 'foobar', 'decode zurück' );
$s = Totp::generate_secret();
check( 32 === strlen( $s ), 'Secret hat 32 Zeichen (160 Bit)' );

echo "\nVerifikation:\n";
$t    = 1700000000;
$code = Totp::code_at( $s, intdiv( $t, 30 ) );
check( false !== Totp::verify( $s, $code, 0, $t ), 'aktueller Code gültig' );
check( false !== Totp::verify( $s, Totp::code_at( $s, intdiv( $t, 30 ) - 1 ), 0, $t ), 'vorheriges Fenster gültig (Uhrdrift)' );
check( false === Totp::verify( $s, Totp::code_at( $s, intdiv( $t, 30 ) - 3 ), 0, $t ), 'alter Code ungültig' );
$step = Totp::verify( $s, $code, 0, $t );
check( false === Totp::verify( $s, $code, $step, $t ), 'Replay desselben Codes abgelehnt' );
check( false === Totp::verify( $s, '12345', 0, $t ), 'falsche Länge abgelehnt' );
check( false !== Totp::verify( $s, substr( $code, 0, 3 ) . ' ' . substr( $code, 3 ), 0, $t ), 'Code mit Leerzeichen akzeptiert' );
$uri = Totp::uri( $s, 'micha@example.de', 'Potsdam Royals Shop' );
check( 0 === strpos( $uri, 'otpauth://totp/Potsdam%20Royals%20Shop:micha%40example.de?secret=' ), 'otpauth-URI korrekt' );

echo "\nVerschlüsselung:\n";
$enc = Crypto::encrypt( $s );
check( $enc !== $s && 0 === strpos( $enc, 'v1:' ), 'Secret verschlüsselt gespeichert' );
check( Crypto::decrypt( $enc ) === $s, 'Entschlüsselung korrekt' );
$tampered = substr( $enc, 0, -2 ) . ( 'A' === substr( $enc, -2, 1 ) ? 'B' : 'A' ) . substr( $enc, -1 );
check( null === Crypto::decrypt( $tampered ), 'Manipuliertes Chiffrat wird abgelehnt (GCM)' );
check( Crypto::b64u_decode( Crypto::b64u_encode( "\xff\xfe\x00abc" ) ) === "\xff\xfe\x00abc", 'base64url Roundtrip' );
done();
