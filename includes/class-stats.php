<?php
/**
 * Statistik aus dem Protokoll (nur Lesen) und die REST-Route dafür.
 *
 * Es wird nur ausgewertet, was die Firewall ohnehin protokolliert (Sperren, Lernmodus-Treffer,
 * Anmeldungen, Rate-Limit, 404-Flut). Normale Seitenaufrufe stehen nicht im Protokoll.
 *
 * @package FGShield
 */
namespace FGShield;
defined( 'ABSPATH' ) || exit;
/**
 * Stats.
 */
class Stats {
	const ROUTE_NS = 'fgs/v1';
	/** Ereignisse je Angriffsart (Reihenfolge = Reihenfolge in der Grafik). */
	const ARTEN = array(
		'waf'      => array( 'waf_block', 'waf_learn', 'klasse_learn', 'klasse_block' ),
		'login'    => array( 'login_failed', 'login_lockout', 'login_blocked_user' ),
		'rate'     => array( 'rate_limit' ),
		'notfound' => array( 'notfound_flood' ),
	);
	/** @var Stats|null */
	private static $instance = null;
	/**
	 * Singleton.
	 *
	 * @return Stats
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}
	/**
	 * Hooks.
	 */
	public function register() {
		add_action( 'rest_api_init', array( $this, 'routes' ) );
	}
	/**
	 * Route /wp-json/fgs/v1/statistik – nur für Verwalter.
	 */
	public function routes() {
		register_rest_route(
			self::ROUTE_NS,
			'/statistik',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'rest' ),
				'permission_callback' => function () {
					return current_user_can( Admin::CAP );
				},
				'args'                => array(
					'zeitraum' => array(
						'default'           => 24,
						'sanitize_callback' => 'absint',
						'validate_callback' => function ( $v ) {
							return in_array( (int) $v, array( 24, 168, 720 ), true );
						},
					),
				),
			)
		);
	}
	/**
	 * REST-Antwort.
	 *
	 * @param \WP_REST_Request $req Anfrage.
	 * @return \WP_REST_Response
	 */
	public function rest( $req ) {
		$hours = (int) $req->get_param( 'zeitraum' );
		$data  = self::cached( $hours );
		$res   = new \WP_REST_Response( $data );
		$res->header( 'Cache-Control', 'no-store' );
		return $res;
	}
	/**
	 * Ergebnis kurz zwischenspeichern (die Seite fragt alle 30 Sekunden).
	 *
	 * @param int $hours Zeitraum in Stunden (24, 168, 720).
	 * @return array
	 */
	public static function cached( $hours ) {
		$key = 'fgs_stat_' . $hours;
		$hit = get_transient( $key );
		if ( is_array( $hit ) ) {
			return $hit;
		}
		$now  = time();
		$rows = self::rows( $now - 30 * DAY_IN_SECONDS );
		$out  = self::aggregate( $rows, $now, $hours, 'wp_date' );
		$out['ips']    = self::top_ips( $now - $hours * HOUR_IN_SECONDS );
		$out['ziele']  = self::top_ziele( $now - $hours * HOUR_IN_SECONDS );
		$out['muster'] = self::top_muster( $now - $hours * HOUR_IN_SECONDS );
		$out['modus']  = (string) Settings::get( 'waf_mode' );
		$out['gesperrt'] = self::gesperrt( Blocklist::active() );
		set_transient( $key, $out, 30 );
		return $out;
	}
	/**
	 * Zählungen der letzten 30 Tage, je Stunde, Ereignis und Benutzerart.
	 *
	 * @param int $since Unix-Zeit.
	 * @return array Zeilen mit h (Stunden seit 1970), event, klasse, c.
	 */
	public static function rows( $since ) {
		global $wpdb;
		$table = $wpdb->prefix . 'fgs_log';
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT FLOOR(created / 3600) h, event, klasse, COUNT(*) c FROM {$table} WHERE created >= %d GROUP BY h, event, klasse", $since ), ARRAY_A );
	}
	/**
	 * Reine Rechnung ohne Datenbank (testbar).
	 *
	 * @param array    $rows  Ergebnis von rows().
	 * @param int      $now   Jetzt (Unix-Zeit).
	 * @param int      $hours 24, 168 oder 720.
	 * @param callable $date  Wie wp_date( format, timestamp ).
	 * @return array
	 */
	public static function aggregate( array $rows, $now, $hours, $date ) {
		$daily   = $hours > 24;
		$nb      = $daily ? (int) ( $hours / 24 ) : 24;
		$labels  = array();
		$keys    = array();
		for ( $i = $nb - 1; $i >= 0; $i-- ) {
			$ts       = $daily ? $now - $i * DAY_IN_SECONDS : $now - $i * HOUR_IN_SECONDS;
			$keys[]   = $date( $daily ? 'Y-m-d' : 'Y-m-d H', $ts );
			$labels[] = $date( $daily ? ( 168 === $hours ? 'D' : 'j.' ) : 'H:i', $ts );
		}
		$index = array_flip( $keys );
		$reihe = array();
		foreach ( array_keys( self::ARTEN ) as $a ) {
			$reihe[ $a ] = array_fill( 0, $nb, 0 );
		}
		$ev2art = array();
		foreach ( self::ARTEN as $a => $evs ) {
			foreach ( $evs as $e ) {
				$ev2art[ $e ] = $a;
			}
		}
		$logins = array(
			'ok'         => array_fill( 0, $nb, 0 ),
			'falsch'     => array_fill( 0, $nb, 0 ),
			'tfa_falsch' => array_fill( 0, $nb, 0 ),
		);
		$login_map = array(
			'login_success' => 'ok',
			'login_failed'  => 'falsch',
			'tfa_failed'    => 'tfa_falsch',
		);
		$heat    = array_fill( 0, 7, array_fill( 0, 24, 0 ) );
		$art     = array( 'gast' => 0, 'kunde' => 0, 'admin' => 0, 'angemeldet' => 0, 'unbekannt' => 0 );
		$kacheln = array( 'angriffe' => 0, 'wuerde_blocken' => 0, 'login_ok' => 0, 'login_falsch' => 0 );
		foreach ( $rows as $r ) {
			$ts = (int) $r['h'] * HOUR_IN_SECONDS;
			$c  = (int) $r['c'];
			$ev = (string) $r['event'];
			if ( isset( $ev2art[ $ev ] ) ) {
				// Heatmap: immer die letzten 30 Tage.
				$heat[ (int) $date( 'N', $ts ) - 1 ][ (int) $date( 'G', $ts ) ] += $c;
			}
			$k = $date( $daily ? 'Y-m-d' : 'Y-m-d H', $ts );
			if ( ! isset( $index[ $k ] ) ) {
				continue;
			}
			$i = $index[ $k ];
			if ( isset( $ev2art[ $ev ] ) ) {
				$reihe[ $ev2art[ $ev ] ][ $i ] += $c;
				$kl = (string) $r['klasse'];
				$art[ isset( $art[ $kl ] ) ? $kl : 'unbekannt' ] += $c;
				$kacheln['angriffe'] += $c;
				if ( in_array( $ev, array( 'waf_learn', 'klasse_learn' ), true ) ) {
					$kacheln['wuerde_blocken'] += $c;
				}
			}
			if ( isset( $login_map[ $ev ] ) ) {
				$logins[ $login_map[ $ev ] ][ $i ] += $c;
				if ( 'ok' === $login_map[ $ev ] ) {
					$kacheln['login_ok'] += $c;
				} elseif ( 'falsch' === $login_map[ $ev ] ) {
					$kacheln['login_falsch'] += $c;
				}
			}
		}
		return array(
			'zeitraum' => $hours,
			'bis'      => $now,
			'labels'   => $labels,
			'reihe'    => $reihe,
			'logins'   => $logins,
			'art'      => $art,
			'kacheln'  => $kacheln,
			'heatmap'  => $heat,
		);
	}
	/**
	 * Aktive Sperren nach Grund zählen (ohne IPs).
	 *
	 * @param array $rows Zeilen aus Blocklist::active().
	 * @return array Grund => Anzahl, dazu dauerhaft.
	 */
	public static function gesperrt( array $rows ) {
		$out = array( 'gesamt' => 0, 'dauerhaft' => 0, 'gruende' => array() );
		foreach ( $rows as $r ) {
			$g = (string) ( $r['reason'] ?? 'manual' );
			$out['gruende'][ $g ] = ( $out['gruende'][ $g ] ?? 0 ) + 1;
			$out['gesamt']++;
			if ( empty( $r['expires'] ) ) {
				$out['dauerhaft']++;
			}
		}
		return $out;
	}
	/**
	 * IP für die Anzeige kürzen: IPv4 ohne letztes Oktett, IPv6 nur die ersten drei Blöcke.
	 *
	 * @param string $ip IP.
	 * @return string
	 */
	public static function mask_ip( $ip ) {
		$ip = (string) $ip;
		if ( false !== strpos( $ip, ':' ) ) {
			$bin = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			return false === $bin || 16 !== strlen( $bin ) ? '' : inet_ntop( substr( $bin, 0, 6 ) . str_repeat( "\0", 10 ) ) . 'x';
		}
		$p = explode( '.', $ip );
		return 4 === count( $p ) ? $p[0] . '.' . $p[1] . '.' . $p[2] . '.x' : '';
	}
	/**
	 * Häufigste IPs (gekürzt).
	 *
	 * @param int $since Unix-Zeit.
	 * @return array
	 */
	public static function top_ips( $since ) {
		$out = array();
		foreach ( Log::top_ips( $since, 5 ) as $r ) {
			$out[] = array( 'ip' => self::mask_ip( $r['ip'] ), 'treffer' => (int) $r['c'] );
		}
		return $out;
	}
	/**
	 * Häufigste Ziele (nur Pfad ohne Suchanteil, damit keine Eingaben im Ergebnis stehen).
	 *
	 * @param int $since Unix-Zeit.
	 * @return array
	 */
	public static function top_ziele( $since ) {
		global $wpdb;
		$table = $wpdb->prefix . 'fgs_log';
		$evs   = array( 'waf_block', 'waf_learn', 'rate_limit', 'notfound_flood', 'login_failed', 'login_lockout', 'xmlrpc_blocked' );
		$in    = implode( ',', array_fill( 0, count( $evs ), '%s' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.DirectDatabaseQuery
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT uri, COUNT(*) c FROM {$table} WHERE created >= %d AND uri <> '' AND event IN ($in) GROUP BY uri ORDER BY c DESC LIMIT 200", array_merge( array( $since ), $evs ) ), ARRAY_A );
		return self::merge_pfade( $rows );
	}
	/**
	 * Pfade ohne Suchanteil zusammenfassen (testbar).
	 *
	 * @param array $rows Zeilen mit uri, c.
	 * @return array
	 */
	public static function merge_pfade( array $rows ) {
		$sum = array();
		foreach ( $rows as $r ) {
			$pfad = (string) strtok( (string) $r['uri'], '?' );
			$pfad = substr( $pfad, 0, 80 );
			$sum[ $pfad ] = ( $sum[ $pfad ] ?? 0 ) + (int) $r['c'];
		}
		arsort( $sum );
		$out = array();
		foreach ( array_slice( $sum, 0, 5, true ) as $pfad => $c ) {
			$out[] = array( 'pfad' => (string) $pfad, 'treffer' => $c );
		}
		return $out;
	}
	/**
	 * Häufigste Angriffsmuster (Regeltext der Firewall).
	 *
	 * @param int $since Unix-Zeit.
	 * @return array
	 */
	public static function top_muster( $since ) {
		global $wpdb;
		$table = $wpdb->prefix . 'fgs_log';
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$rows = (array) $wpdb->get_results( $wpdb->prepare( "SELECT message, COUNT(*) c FROM {$table} WHERE created >= %d AND event IN ('waf_block','waf_learn') GROUP BY message ORDER BY c DESC LIMIT 5", $since ), ARRAY_A );
		$out  = array();
		foreach ( $rows as $r ) {
			$out[] = array( 'muster' => (string) preg_replace( '/ \(fremd.*$/u', '', (string) $r['message'] ), 'treffer' => (int) $r['c'] );
		}
		return $out;
	}
}
