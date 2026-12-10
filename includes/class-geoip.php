<?php
/**
 * Länder-Erkennung mit lokaler Datenbank (DB-IP „IP to Country Lite“, CC BY 4.0). Es wird nie eine
 * Besucher-IP an Dritte gesendet; heruntergeladen wird nur die Datei (monatlich).
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Geoip.
 */
class Geoip {
	const URL    = 'https://download.db-ip.com/free/dbip-country-lite-%s.mmdb.gz';
	const MAXSIZE = 52428800; // 50 MB entpackt.

	/** @var Mmdb|false|null */
	private static $reader;
	/** @var array */
	private static $cache = array();

	/**
	 * Eingeschaltet?
	 *
	 * @return bool
	 */
	public static function active() {
		return (bool) Settings::get( 'geoip_enabled' ) && self::file_exists();
	}

	/**
	 * Ordner in den Uploads (mit Zugriffssperre).
	 *
	 * @return string
	 */
	public static function dir() {
		$u = wp_upload_dir( null, false );
		return trailingslashit( $u['basedir'] ) . 'fgs-geoip';
	}

	/**
	 * Pfad der Datei.
	 *
	 * @return string
	 */
	public static function file() {
		return self::dir() . '/country.mmdb';
	}

	/**
	 * Datei vorhanden?
	 *
	 * @return bool
	 */
	public static function file_exists() {
		return is_readable( self::file() );
	}

	/**
	 * Ländercode zu einer IP (leer, wenn aus, privat oder unbekannt).
	 *
	 * @param string $ip IP.
	 * @return string
	 */
	public static function land( $ip ) {
		$ip = (string) $ip;
		if ( isset( self::$cache[ $ip ] ) ) {
			return self::$cache[ $ip ];
		}
		$land = '';
		try {
			$land = self::land_suchen( $ip );
		} catch ( \Throwable $e ) {
			$land = '';
		}
		self::$cache[ $ip ] = $land;
		return $land;
	}

	/**
	 * Eigentliche Suche (Aufrufer fängt alle Fehler ab).
	 *
	 * @param string $ip IP.
	 * @return string
	 */
	private static function land_suchen( $ip ) {
		$land = '';
		if ( self::active() && filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
			if ( null === self::$reader ) {
				try {
					self::$reader = new Mmdb( self::file() );
				} catch ( \Throwable $e ) {
					self::$reader = false;
				}
			}
			if ( self::$reader ) {
				try {
					$land = self::$reader->country( $ip );
				} catch ( \Throwable $e ) {
					$land = '';
				}
			}
		}
		return $land;
	}

	/**
	 * Stand der Datenbank (Unix-Zeit der Erstellung) oder 0.
	 *
	 * @return int
	 */
	public static function stand() {
		$m = get_option( 'fgs_geoip_meta' );
		return is_array( $m ) ? (int) ( $m['build'] ?? 0 ) : 0;
	}

	/**
	 * Datei laden und prüfen (aktueller, sonst Vormonat).
	 *
	 * @return array [ bool ok, string Text ].
	 */
	public static function update() {
		require_once ABSPATH . 'wp-admin/includes/file.php';
		$dir = self::dir();
		if ( ! wp_mkdir_p( $dir ) ) {
			return array( false, 'Ordner in den Uploads nicht beschreibbar.' );
		}
		if ( ! file_exists( $dir . '/.htaccess' ) ) {
			file_put_contents( $dir . '/.htaccess', "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nDeny from all\n</IfModule>\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			file_put_contents( $dir . '/index.php', "<?php\n// Silence is golden.\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		}
		if ( ! function_exists( 'gzopen' ) ) {
			return array( false, 'PHP-Erweiterung zlib fehlt (gzopen).' );
		}
		if ( get_transient( 'fgs_geoip_lock' ) ) {
			return array( false, 'Ein Download läuft bereits. Bitte in einigen Minuten erneut versuchen.' );
		}
		set_transient( 'fgs_geoip_lock', 1, 5 * MINUTE_IN_SECONDS );
		$res = self::laden( $dir );
		delete_transient( 'fgs_geoip_lock' );
		return $res;
	}

	/**
	 * Eigentlicher Download (Aufrufer hält die Sperre).
	 *
	 * @param string $dir Zielordner.
	 * @return array
	 */
	private static function laden( $dir ) {
		$fehler = 'Download nicht möglich.';
		foreach ( array( 0, 1 ) as $zurueck ) {
			$monat = wp_date( 'Y-m', strtotime( '-' . $zurueck . ' month' ) );
			$gz    = wp_tempnam( 'fgs-geoip.gz' );
			$r     = wp_remote_get( sprintf( self::URL, $monat ), array( 'timeout' => 120, 'stream' => true, 'filename' => $gz, 'limit_response_size' => 20971520 ) );
			if ( is_wp_error( $r ) || 200 !== (int) wp_remote_retrieve_response_code( $r ) ) {
				$fehler = is_wp_error( $r ) ? $r->get_error_message() : 'Server antwortete ' . wp_remote_retrieve_response_code( $r ) . ' für ' . $monat;
				@unlink( $gz ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
				continue;
			}
			$tmp = $dir . '/neu-' . wp_generate_password( 8, false ) . '.tmp';
			$ok  = self::entpacken( $gz, $tmp );
			@unlink( $gz ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
			if ( ! $ok ) {
				@unlink( $tmp ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
				$fehler = 'Datei nicht entpackbar.';
				continue;
			}
			try {
				$m = new Mmdb( $tmp );
				$t = (string) ( $m->meta()['database_type'] ?? '' );
				if ( false === stripos( $t, 'Country' ) || '' === $m->country( '8.8.8.8' ) ) {
					throw new \RuntimeException( 'Unerwarteter Inhalt' );
				}
				$build = (int) ( $m->meta()['build_epoch'] ?? 0 );
				unset( $m );
			} catch ( \Throwable $e ) {
				@unlink( $tmp ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
				$fehler = 'Datei ungültig: ' . $e->getMessage();
				continue;
			}
			if ( ! rename( $tmp, self::file() ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions
				@unlink( $tmp ); // phpcs:ignore WordPress.PHP.NoSilencedErrors, WordPress.WP.AlternativeFunctions
				$fehler = 'Datei konnte nicht ersetzt werden.';
				continue;
			}
			update_option( 'fgs_geoip_meta', array( 'build' => $build, 'geladen' => time(), 'monat' => $monat ), false );
			self::$reader = null;
			self::$cache  = array();
			return array( true, 'Länder-Datenbank ' . $monat . ' geladen.' );
		}
		return array( false, $fehler );
	}

	/**
	 * .gz sicher entpacken (Größenbegrenzung).
	 *
	 * @param string $gz  Quelle.
	 * @param string $out Ziel.
	 * @return bool
	 */
	private static function entpacken( $gz, $out ) {
		$in = gzopen( $gz, 'rb' );
		$o  = fopen( $out, 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		if ( ! $in || ! $o ) {
			if ( $in ) {
				gzclose( $in );
			}
			if ( $o ) {
				fclose( $o ); // phpcs:ignore WordPress.WP.AlternativeFunctions
			}
			return false;
		}
		$n = 0;
		while ( ! gzeof( $in ) ) {
			$b  = gzread( $in, 65536 );
			$n += strlen( (string) $b );
			if ( false === $b || $n > self::MAXSIZE ) {
				fclose( $o ); // phpcs:ignore WordPress.WP.AlternativeFunctions
				gzclose( $in );
				return false;
			}
			fwrite( $o, $b ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		}
		fclose( $o ); // phpcs:ignore WordPress.WP.AlternativeFunctions
		gzclose( $in );
		return $n > 1000;
	}

	/**
	 * Tägliche Wartung: alle ~30 Tage neu laden, wenn eingeschaltet.
	 */
	public static function maintain() {
		if ( ! Settings::get( 'geoip_enabled' ) ) {
			return;
		}
		$m = get_option( 'fgs_geoip_meta' );
		$m = is_array( $m ) ? $m : array();
		if ( time() - (int) ( $m['versuch'] ?? 0 ) < DAY_IN_SECONDS ) {
			return; // Höchstens ein Versuch pro Tag, auch nach Fehlern.
		}
		if ( self::file_exists() && time() - (int) ( $m['geladen'] ?? 0 ) <= 30 * DAY_IN_SECONDS ) {
			return;
		}
		update_option( 'fgs_geoip_meta', array_merge( $m, array( 'versuch' => time() ) ), false );
		try {
			self::update();
		} catch ( \Throwable $e ) {
			Log::add( 'settings_changed', 'Länder-Datenbank: Aktualisierung fehlgeschlagen', array( 'severity' => Log::INFO ) );
		}
	}

	/**
	 * Ausgeschrieben (Deutsch) zu einem Ländercode.
	 *
	 * @param string $code ISO-Code.
	 * @return string
	 */
	public static function name( $code ) {
		if ( class_exists( '\Locale' ) ) {
			$n = \Locale::getDisplayRegion( '-' . $code, 'de' );
			if ( $n && $n !== $code ) {
				return $n;
			}
		}
		return $code;
	}
}
