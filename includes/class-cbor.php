<?php
/**
 * Minimaler, strikter CBOR-Decoder (RFC 8949) für WebAuthn-Daten.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Cbor.
 */
class Cbor {

	/**
	 * Maximale Verschachtelungstiefe.
	 */
	const MAX_DEPTH = 16;

	/**
	 * Dekodiert genau ein Element ab $offset (Offset wird fortgeschrieben).
	 *
	 * @param string $data   Daten.
	 * @param int    $offset Offset (by reference).
	 * @param int    $depth  Tiefe.
	 * @return mixed
	 * @throws \UnexpectedValueException Bei ungültigen Daten.
	 */
	public static function decode( $data, &$offset = 0, $depth = 0 ) {
		if ( $depth > self::MAX_DEPTH ) {
			throw new \UnexpectedValueException( 'CBOR zu tief verschachtelt' );
		}
		$initial = self::byte( $data, $offset );
		$major   = $initial >> 5;
		$info    = $initial & 0x1f;

		if ( 7 === $major ) {
			return self::simple( $data, $offset, $info );
		}

		$length = self::length( $data, $offset, $info );

		switch ( $major ) {
			case 0: // Unsigned int.
				return $length;
			case 1: // Negative int.
				return -1 - $length;
			case 2: // Byte string.
			case 3: // Text string.
				if ( $length > strlen( $data ) - $offset ) {
					throw new \UnexpectedValueException( 'CBOR-String abgeschnitten' );
				}
				$value   = substr( $data, $offset, $length );
				$offset += $length;
				return $value;
			case 4: // Array.
				$out = array();
				for ( $i = 0; $i < $length; $i++ ) {
					$out[] = self::decode( $data, $offset, $depth + 1 );
				}
				return $out;
			case 5: // Map.
				$out = array();
				for ( $i = 0; $i < $length; $i++ ) {
					$key = self::decode( $data, $offset, $depth + 1 );
					if ( ! is_int( $key ) && ! is_string( $key ) ) {
						throw new \UnexpectedValueException( 'Ungültiger CBOR-Map-Schlüssel' );
					}
					$out[ $key ] = self::decode( $data, $offset, $depth + 1 );
				}
				return $out;
			case 6: // Tag → Inhalt.
				return self::decode( $data, $offset, $depth + 1 );
		}
		throw new \UnexpectedValueException( 'Unbekannter CBOR-Typ' );
	}

	/**
	 * Dekodiert und verlangt, dass alle Bytes verbraucht wurden.
	 *
	 * @param string $data Daten.
	 * @return mixed
	 * @throws \UnexpectedValueException Bei Restbytes.
	 */
	public static function decode_all( $data ) {
		$offset = 0;
		$value  = self::decode( $data, $offset );
		if ( strlen( $data ) !== $offset ) {
			throw new \UnexpectedValueException( 'Unerwartete Restdaten nach CBOR' );
		}
		return $value;
	}

	/**
	 * Ein Byte lesen.
	 *
	 * @param string $data   Daten.
	 * @param int    $offset Offset.
	 * @return int
	 * @throws \UnexpectedValueException Ende erreicht.
	 */
	private static function byte( $data, &$offset ) {
		if ( $offset >= strlen( $data ) ) {
			throw new \UnexpectedValueException( 'CBOR unerwartet zu Ende' );
		}
		return ord( $data[ $offset++ ] );
	}

	/**
	 * Länge/Wert aus Zusatzinformation.
	 *
	 * @param string $data   Daten.
	 * @param int    $offset Offset.
	 * @param int    $info   Zusatzinfo.
	 * @return int
	 * @throws \UnexpectedValueException Ungültig.
	 */
	private static function length( $data, &$offset, $info ) {
		if ( $info < 24 ) {
			return $info;
		}
		$sizes = array( 24 => 1, 25 => 2, 26 => 4, 27 => 8 );
		if ( ! isset( $sizes[ $info ] ) ) {
			throw new \UnexpectedValueException( 'Unbestimmte CBOR-Längen werden nicht unterstützt' );
		}
		$n = $sizes[ $info ];
		if ( $offset + $n > strlen( $data ) ) {
			throw new \UnexpectedValueException( 'CBOR-Länge abgeschnitten' );
		}
		$value = 0;
		for ( $i = 0; $i < $n; $i++ ) {
			$value = ( $value << 8 ) | ord( $data[ $offset + $i ] );
		}
		$offset += $n;
		if ( $value < 0 ) {
			throw new \UnexpectedValueException( 'CBOR-Wert zu groß' );
		}
		return $value;
	}

	/**
	 * Einfache Werte und Fließkommazahlen.
	 *
	 * @param string $data   Daten.
	 * @param int    $offset Offset.
	 * @param int    $info   Zusatzinfo.
	 * @return mixed
	 * @throws \UnexpectedValueException Ungültig.
	 */
	private static function simple( $data, &$offset, $info ) {
		switch ( $info ) {
			case 20:
				return false;
			case 21:
				return true;
			case 22:
			case 23:
				return null;
			case 25:
				$bits    = unpack( 'n', substr( $data, $offset, 2 ) )[1];
				$offset += 2;
				$exp     = ( $bits >> 10 ) & 0x1f;
				$mant    = $bits & 0x3ff;
				$val     = 0 === $exp ? $mant * 2 ** -24 : ( 31 === $exp ? ( $mant ? NAN : INF ) : ( $mant + 1024 ) * 2 ** ( $exp - 25 ) );
				return ( $bits & 0x8000 ) ? -$val : $val;
			case 26:
				$val     = unpack( 'G', substr( $data, $offset, 4 ) )[1];
				$offset += 4;
				return $val;
			case 27:
				$val     = unpack( 'E', substr( $data, $offset, 8 ) )[1];
				$offset += 8;
				return $val;
		}
		throw new \UnexpectedValueException( 'Unbekannter CBOR-Simple-Wert' );
	}
}
