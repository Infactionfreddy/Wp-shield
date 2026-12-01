<?php
/**
 * WebAuthn-Kern (Level 2): authenticatorData, COSE-Schlüssel, Signaturprüfung.
 * Unterstützt ES256 (-7), EdDSA/Ed25519 (-8) und RS256 (-257).
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Webauthn.
 */
class Webauthn {

	const FLAG_UP = 0x01;
	const FLAG_UV = 0x04;
	const FLAG_BE = 0x08;
	const FLAG_BS = 0x10;
	const FLAG_AT = 0x40;
	const FLAG_ED = 0x80;

	const ALG_ES256 = -7;
	const ALG_EDDSA = -8;
	const ALG_RS256 = -257;

	/**
	 * authenticatorData zerlegen.
	 *
	 * @param string $bin Binär.
	 * @return array
	 * @throws \UnexpectedValueException Ungültig.
	 */
	public static function parse_auth_data( $bin ) {
		if ( strlen( $bin ) < 37 ) {
			throw new \UnexpectedValueException( 'authenticatorData zu kurz' );
		}
		$out = array(
			'rp_id_hash' => substr( $bin, 0, 32 ),
			'flags'      => ord( $bin[32] ),
			'sign_count' => unpack( 'N', substr( $bin, 33, 4 ) )[1],
			'aaguid'     => '',
			'cred_id'    => '',
			'cose'       => null,
		);
		$offset = 37;
		if ( $out['flags'] & self::FLAG_AT ) {
			if ( strlen( $bin ) < $offset + 18 ) {
				throw new \UnexpectedValueException( 'attestedCredentialData zu kurz' );
			}
			$out['aaguid'] = substr( $bin, $offset, 16 );
			$offset       += 16;
			$len           = unpack( 'n', substr( $bin, $offset, 2 ) )[1];
			$offset       += 2;
			if ( $len < 16 || $len > 1023 || strlen( $bin ) < $offset + $len ) {
				throw new \UnexpectedValueException( 'Ungültige Credential-ID-Länge' );
			}
			$out['cred_id'] = substr( $bin, $offset, $len );
			$offset        += $len;
			$out['cose']    = Cbor::decode( $bin, $offset );
			if ( ! is_array( $out['cose'] ) ) {
				throw new \UnexpectedValueException( 'COSE-Schlüssel ungültig' );
			}
		}
		if ( $out['flags'] & self::FLAG_ED ) {
			Cbor::decode( $bin, $offset ); // Extensions überspringen.
		}
		if ( strlen( $bin ) !== $offset ) {
			throw new \UnexpectedValueException( 'Unerwartete Restdaten in authenticatorData' );
		}
		return $out;
	}

	/**
	 * COSE-Schlüssel → speicherbares Format.
	 *
	 * @param array $cose COSE-Map.
	 * @return array [key-string, alg]
	 * @throws \UnexpectedValueException Nicht unterstützt.
	 */
	public static function cose_to_key( array $cose ) {
		$kty = isset( $cose[1] ) ? $cose[1] : null;
		$alg = isset( $cose[3] ) ? $cose[3] : null;

		// EC2 / P-256 / ES256.
		if ( 2 === $kty && self::ALG_ES256 === $alg ) {
			if ( ( $cose[-1] ?? null ) !== 1 || strlen( $cose[-2] ?? '' ) !== 32 || strlen( $cose[-3] ?? '' ) !== 32 ) {
				throw new \UnexpectedValueException( 'Ungültiger P-256-Schlüssel' );
			}
			$der = hex2bin( '3059301306072a8648ce3d020106082a8648ce3d030107034200' ) . "\x04" . $cose[-2] . $cose[-3];
			return array( self::pem( $der ), self::ALG_ES256 );
		}

		// OKP / Ed25519 / EdDSA.
		if ( 1 === $kty && self::ALG_EDDSA === $alg ) {
			if ( ( $cose[-1] ?? null ) !== 6 || strlen( $cose[-2] ?? '' ) !== 32 ) {
				throw new \UnexpectedValueException( 'Ungültiger Ed25519-Schlüssel' );
			}
			return array( 'ed25519:' . Crypto::b64u_encode( $cose[-2] ), self::ALG_EDDSA );
		}

		// RSA / RS256.
		if ( 3 === $kty && self::ALG_RS256 === $alg ) {
			$n = $cose[-1] ?? '';
			$e = $cose[-2] ?? '';
			if ( strlen( $n ) < 256 || '' === $e ) {
				throw new \UnexpectedValueException( 'Ungültiger RSA-Schlüssel (min. 2048 Bit)' );
			}
			$rsa = self::der_seq( self::der_int( $n ) . self::der_int( $e ) );
			$alg_id = self::der_seq( hex2bin( '06092a864886f70d0101010500' ) );
			$der = self::der_seq( $alg_id . "\x03" . self::der_len( strlen( $rsa ) + 1 ) . "\x00" . $rsa );
			return array( self::pem( $der ), self::ALG_RS256 );
		}

		throw new \UnexpectedValueException( 'Nicht unterstützter Schlüsseltyp/Algorithmus' );
	}

	/**
	 * Signatur prüfen.
	 *
	 * @param string $key  Gespeicherter Schlüssel.
	 * @param int    $alg  Algorithmus.
	 * @param string $data Signierte Daten.
	 * @param string $sig  Signatur.
	 * @return bool
	 */
	public static function verify_signature( $key, $alg, $data, $sig ) {
		if ( self::ALG_EDDSA === (int) $alg ) {
			if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) || 0 !== strpos( $key, 'ed25519:' ) || 64 !== strlen( $sig ) ) {
				return false;
			}
			$pub = Crypto::b64u_decode( substr( $key, 8 ) );
			return false !== $pub && 32 === strlen( $pub ) && sodium_crypto_sign_verify_detached( $sig, $data, $pub );
		}
		if ( in_array( (int) $alg, array( self::ALG_ES256, self::ALG_RS256 ), true ) ) {
			$pub = openssl_pkey_get_public( $key );
			if ( false === $pub ) {
				return false;
			}
			return 1 === openssl_verify( $data, $sig, $pub, OPENSSL_ALGO_SHA256 );
		}
		return false;
	}

	/**
	 * clientDataJSON prüfen.
	 *
	 * @param string   $raw       Roh-JSON.
	 * @param string   $type      webauthn.create|webauthn.get.
	 * @param string   $challenge Erwartete Challenge (base64url).
	 * @param string[] $origins   Erlaubte Origins.
	 * @return true|string Fehlertext.
	 */
	public static function check_client_data( $raw, $type, $challenge, array $origins ) {
		$cd = json_decode( (string) $raw, true );
		if ( ! is_array( $cd ) ) {
			return 'clientDataJSON ungültig';
		}
		if ( ( $cd['type'] ?? '' ) !== $type ) {
			return 'Falscher Vorgangstyp';
		}
		if ( '' === $challenge || ! is_string( $cd['challenge'] ?? null ) || ! hash_equals( $challenge, $cd['challenge'] ) ) {
			return 'Challenge stimmt nicht überein';
		}
		if ( ! in_array( rtrim( (string) ( $cd['origin'] ?? '' ), '/' ), $origins, true ) ) {
			return 'Ungültige Herkunft (Origin)';
		}
		if ( ! empty( $cd['crossOrigin'] ) ) {
			return 'Cross-Origin nicht erlaubt';
		}
		return true;
	}

	/**
	 * Flags + RP-ID prüfen.
	 *
	 * @param array  $auth       Geparste authData.
	 * @param string $rp_id      RP-ID.
	 * @param bool   $require_uv UV verlangen.
	 * @return true|string
	 */
	public static function check_auth_data( array $auth, $rp_id, $require_uv ) {
		if ( ! hash_equals( hash( 'sha256', $rp_id, true ), $auth['rp_id_hash'] ) ) {
			return 'RP-ID stimmt nicht';
		}
		if ( ! ( $auth['flags'] & self::FLAG_UP ) ) {
			return 'Benutzeranwesenheit nicht bestätigt';
		}
		if ( $require_uv && ! ( $auth['flags'] & self::FLAG_UV ) ) {
			return 'Benutzerverifizierung (PIN/Biometrie) fehlt';
		}
		return true;
	}

	/**
	 * PEM aus DER.
	 *
	 * @param string $der DER.
	 * @return string
	 */
	private static function pem( $der ) {
		return "-----BEGIN PUBLIC KEY-----\n" . chunk_split( base64_encode( $der ), 64, "\n" ) . "-----END PUBLIC KEY-----\n"; // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
	}

	/**
	 * DER-Länge.
	 *
	 * @param int $len Länge.
	 * @return string
	 */
	private static function der_len( $len ) {
		if ( $len < 128 ) {
			return chr( $len );
		}
		$bytes = ltrim( pack( 'N', $len ), "\x00" );
		return chr( 0x80 | strlen( $bytes ) ) . $bytes;
	}

	/**
	 * DER-SEQUENCE.
	 *
	 * @param string $content Inhalt.
	 * @return string
	 */
	private static function der_seq( $content ) {
		return "\x30" . self::der_len( strlen( $content ) ) . $content;
	}

	/**
	 * DER-INTEGER (positiv).
	 *
	 * @param string $bytes Big-Endian.
	 * @return string
	 */
	private static function der_int( $bytes ) {
		$bytes = ltrim( $bytes, "\x00" );
		if ( '' === $bytes || ord( $bytes[0] ) > 0x7f ) {
			$bytes = "\x00" . $bytes;
		}
		return "\x02" . self::der_len( strlen( $bytes ) ) . $bytes;
	}

	/**
	 * AAGUID als UUID-String.
	 *
	 * @param string $bin 16 Byte.
	 * @return string
	 */
	public static function uuid( $bin ) {
		if ( 16 !== strlen( $bin ) ) {
			return '';
		}
		$h = bin2hex( $bin );
		return substr( $h, 0, 8 ) . '-' . substr( $h, 8, 4 ) . '-' . substr( $h, 12, 4 ) . '-' . substr( $h, 16, 4 ) . '-' . substr( $h, 20 );
	}
}
