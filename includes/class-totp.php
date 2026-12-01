<?php
/**
 * TOTP nach RFC 6238 (HMAC-SHA1, 6 Ziffern, 30 s) – kompatibel mit
 * Google Authenticator, Microsoft Authenticator, Authy, 1Password, Bitwarden, Apple Passwörter.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Totp.
 */
class Totp {

	const PERIOD = 30;
	const DIGITS = 6;
	const ALPHA  = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	/**
	 * Neues Secret (160 Bit, Base32).
	 *
	 * @return string
	 */
	public static function generate_secret() {
		return self::base32_encode( random_bytes( 20 ) );
	}

	/**
	 * Base32 kodieren (RFC 4648, ohne Padding).
	 *
	 * @param string $bin Binär.
	 * @return string
	 */
	public static function base32_encode( $bin ) {
		$bits = '';
		foreach ( str_split( $bin ) as $c ) {
			$bits .= str_pad( decbin( ord( $c ) ), 8, '0', STR_PAD_LEFT );
		}
		$out = '';
		foreach ( str_split( $bits, 5 ) as $chunk ) {
			$out .= self::ALPHA[ bindec( str_pad( $chunk, 5, '0' ) ) ];
		}
		return $out;
	}

	/**
	 * Base32 dekodieren.
	 *
	 * @param string $str Text.
	 * @return string
	 */
	public static function base32_decode( $str ) {
		$str  = strtoupper( preg_replace( '/[\s=-]/', '', (string) $str ) );
		$bits = '';
		for ( $i = 0, $n = strlen( $str ); $i < $n; $i++ ) {
			$pos = strpos( self::ALPHA, $str[ $i ] );
			if ( false === $pos ) {
				return '';
			}
			$bits .= str_pad( decbin( $pos ), 5, '0', STR_PAD_LEFT );
		}
		$out = '';
		foreach ( str_split( $bits, 8 ) as $byte ) {
			if ( 8 === strlen( $byte ) ) {
				$out .= chr( bindec( $byte ) );
			}
		}
		return $out;
	}

	/**
	 * Code für einen Zeitschritt (HOTP, RFC 4226).
	 *
	 * @param string $secret   Base32-Secret.
	 * @param int    $timestep Zähler.
	 * @param string $algo     sha1|sha256|sha512.
	 * @param int    $digits   Stellen.
	 * @return string
	 */
	public static function code_at( $secret, $timestep, $algo = 'sha1', $digits = self::DIGITS ) {
		$key     = self::base32_decode( $secret );
		$counter = PHP_INT_SIZE >= 8 ? pack( 'J', $timestep ) : pack( 'NN', 0, $timestep );
		$hash   = hash_hmac( $algo, $counter, $key, true );
		$offset = ord( $hash[ strlen( $hash ) - 1 ] ) & 0x0f;
		$value  = ( ( ord( $hash[ $offset ] ) & 0x7f ) << 24 )
			| ( ( ord( $hash[ $offset + 1 ] ) & 0xff ) << 16 )
			| ( ( ord( $hash[ $offset + 2 ] ) & 0xff ) << 8 )
			| ( ord( $hash[ $offset + 3 ] ) & 0xff );
		return str_pad( (string) ( $value % ( 10 ** $digits ) ), $digits, '0', STR_PAD_LEFT );
	}

	/**
	 * Prüft einen Code (±1 Zeitfenster) mit Replay-Schutz.
	 *
	 * @param string   $secret    Secret.
	 * @param string   $code      Eingabe.
	 * @param int      $last_step Zuletzt verwendeter Schritt (Replay-Schutz).
	 * @param int|null $time      Unix-Zeit (Tests).
	 * @param int      $window    Fenster.
	 * @return int|false Verwendeter Zeitschritt oder false.
	 */
	public static function verify( $secret, $code, $last_step = 0, $time = null, $window = 1 ) {
		$code = preg_replace( '/\D/', '', (string) $code );
		if ( strlen( $code ) !== self::DIGITS || '' === $secret ) {
			return false;
		}
		$now   = intdiv( null === $time ? time() : (int) $time, self::PERIOD );
		$match = false;
		for ( $i = -$window; $i <= $window; $i++ ) {
			$step = $now + $i;
			// Kein Abbruch bei Treffer → konstante Laufzeit.
			if ( hash_equals( self::code_at( $secret, $step ), $code ) && $step > (int) $last_step && false === $match ) {
				$match = $step;
			}
		}
		return $match;
	}

	/**
	 * otpauth://-URI für QR-Codes.
	 *
	 * @param string $secret  Secret.
	 * @param string $account Konto.
	 * @param string $issuer  Aussteller.
	 * @return string
	 */
	public static function uri( $secret, $account, $issuer ) {
		$issuer = str_replace( ':', '', $issuer );
		return sprintf(
			'otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d',
			rawurlencode( $issuer ),
			rawurlencode( $account ),
			$secret,
			rawurlencode( $issuer ),
			self::DIGITS,
			self::PERIOD
		);
	}
}
