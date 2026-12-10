<?php
/**
 * Live-Verkehr: die letzten Protokoll-Ereignisse, per REST für den Reiter „Live“ (nur Verwalter).
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Live-Ansicht.
 */
class Live {
	const MAX = 100;

	/** @var Live|null */
	private static $instance;

	/**
	 * Singleton.
	 *
	 * @return Live
	 */
	public static function instance() {
		if ( ! self::$instance ) {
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
	 * Route /fgs/v1/live?nach=<id>&filter=alle|angriffe|anmeldungen.
	 */
	public function routes() {
		register_rest_route(
			Stats::ROUTE_NS,
			'/live',
			array(
				'methods'             => 'GET',
				'callback'            => array( $this, 'rest' ),
				'permission_callback' => function () {
					return current_user_can( Admin::CAP );
				},
				'args'                => array(
					'nach'   => array( 'default' => 0, 'sanitize_callback' => 'absint' ),
					'filter' => array(
						'default'           => 'alle',
						'validate_callback' => function ( $v ) {
							return in_array( $v, array( 'alle', 'angriffe', 'anmeldungen', 'ausland' ), true );
						},
					),
				),
			)
		);
	}

	/**
	 * Ereignisse je Filter.
	 *
	 * @param string $filter alle|angriffe|anmeldungen.
	 * @return string[]|null null = alle.
	 */
	public static function events( $filter ) {
		if ( 'angriffe' === $filter ) {
			return array( 'waf_block', 'waf_learn', 'rate_limit', 'notfound_flood', 'xmlrpc_blocked', 'user_enum_blocked', 'ip_blocked', 'login_lockout' );
		}
		if ( 'anmeldungen' === $filter ) {
			return array( 'login_success', 'login_failed', 'login_lockout', 'login_blocked_user', 'tfa_success', 'tfa_failed', 'tfa_challenge', 'passkey_login', 'passkey_failed', 'backup_code_used' );
		}
		return null;
	}

	/**
	 * Eine Zeile für die Anzeige (Pfad ohne Query, Text gekürzt).
	 *
	 * @param object $r Datenbankzeile.
	 * @return array
	 */
	public static function zeile( $r ) {
		$labels = Log::labels();
		$path   = (string) wp_parse_url( (string) $r->uri, PHP_URL_PATH );
		return array(
			'id'     => (int) $r->id,
			'zeit'   => (int) $r->created,
			'art'    => (string) $r->event,
			'text'   => $labels[ $r->event ] ?? (string) $r->event,
			'stufe'  => (int) $r->severity,
			'klasse' => (string) $r->klasse,
			'land'   => (string) ( $r->land ?? '' ),
			'ip'     => (string) $r->ip,
			'konto'  => (string) $r->username,
			'pfad'   => mb_substr( $path, 0, 120 ),
			'info'   => mb_substr( wp_strip_all_tags( (string) $r->message ), 0, 140 ),
		);
	}

	/**
	 * Antwort.
	 *
	 * @param \WP_REST_Request $req Anfrage.
	 * @return \WP_REST_Response
	 */
	public function rest( $req ) {
		global $wpdb;
		$table = $wpdb->prefix . 'fgs_log';
		$nach  = (int) $req->get_param( 'nach' );
		$reset = false;
		// Protokoll wurde geleert (IDs beginnen neu): Anzeige zurücksetzen.
		if ( $nach > 0 && $nach > (int) $wpdb->get_var( 'SELECT COALESCE(MAX(id),0) FROM ' . $table ) ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
			$nach  = 0;
			$reset = true;
		}
		$ev    = self::events( (string) $req->get_param( 'filter' ) );
		$where = $wpdb->prepare( 'WHERE id > %d', $nach );
		if ( $ev ) {
			$where .= ' AND event IN (' . implode( ',', array_fill( 0, count( $ev ), '%s' ) ) . ')';
			$where  = $wpdb->prepare( $where, $ev ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		}
		if ( 'ausland' === (string) $req->get_param( 'filter' ) ) {
			$where .= " AND land <> '' AND land <> 'DE'";
		}
		$rows = $wpdb->get_results( 'SELECT id, created, event, severity, klasse, land, ip, username, uri, message FROM ' . $table . ' ' . $where . ' ORDER BY id DESC LIMIT ' . self::MAX ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
		$out  = array_map( array( __CLASS__, 'zeile' ), (array) $rows );
		$res  = new \WP_REST_Response(
			array(
				'zeilen' => $out,
				'max_id' => $out ? $out[0]['id'] : $nach,
				'reset'  => $reset,
			)
		);
		$res->header( 'Cache-Control', 'no-store' );
		return $res;
	}
}
