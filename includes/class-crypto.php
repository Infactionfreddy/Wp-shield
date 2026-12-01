<?php
/**
 * Verschlüsselung von Geheimnissen (TOTP-Secrets) mit AES-256-GCM.
 * Schlüssel wird aus den WordPress-Salts abgeleitet (oder FGS_ENCRYPTION_KEY).
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Crypto.
 */
class Crypto {

	/**
	 * Schlüssel.
	 *
	 * @return string 32 Byte.
	 */
	private static function key() {
		$material = defined( 'FGS_ENCRYPTION_KEY' ) && FGS_ENCRYPTION_KEY ? FGS_ENCRYPTION_KEY : wp_salt( 'secure_auth' );
		return hash_hmac( 'sha256', 'fg-shield-encryption-v1', (string) $material, true );
	}

	/**
	 * Verschlüsseln.
	 *
	 * @param string $plain Klartext.
	 * @return string
	 */
	public static function encrypt( $plain ) {
		$iv  = random_bytes( 12 );
		$tag = '';
		$ct  = openssl_encrypt( (string) $plain, 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, $iv, $tag, 'fgs', 16 );
		if ( false === $ct ) {
			throw new \RuntimeException( 'Verschlüsselung fehlgeschlagen' );
		}
		return 'v1:' . base64_encode( $iv . $tag . $ct ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
	}

	/**
	 * Entschlüsseln.
	 *
	 * @param string $value Chiffrat.
	 * @return string|null Null bei Fehler (z. B. Salts geändert).
	 */
	public static function decrypt( $value ) {
		if ( ! is_string( $value ) || 0 !== strpos( $value, 'v1:' ) ) {
			return null;
		}
		$raw = base64_decode( substr( $value, 3 ), true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
		if ( false === $raw || strlen( $raw ) < 29 ) {
			return null;
		}
		$plain = openssl_decrypt( substr( $raw, 28 ), 'aes-256-gcm', self::key(), OPENSSL_RAW_DATA, substr( $raw, 0, 12 ), substr( $raw, 12, 16 ), 'fgs' );
		return false === $plain ? null : $plain;
	}

	/**
	 * Base64url.
	 *
	 * @param string $bin Binär.
	 * @return string
	 */
	public static function b64u_encode( $bin ) {
		return rtrim( strtr( base64_encode( $bin ), '+/', '-_' ), '=' ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
	}

	/**
	 * Base64url dekodieren.
	 *
	 * @param string $str Text.
	 * @return string|false
	 */
	public static function b64u_decode( $str ) {
		$str = strtr( (string) $str, '-_', '+/' );
		$pad = strlen( $str ) % 4;
		if ( $pad ) {
			$str .= str_repeat( '=', 4 - $pad );
		}
		return base64_decode( $str, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
	}
}
