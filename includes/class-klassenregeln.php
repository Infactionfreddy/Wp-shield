<?php
/**
 * Zugriffsregeln für Benutzerarten.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Regeln für Kunden im Backend und bei REST-Schreibzugriffen.
 */
class Klassenregeln {

	/** @var Klassenregeln|null */
	private static $instance = null;

	/** @var array Hook => kurze, datenfreie Beschreibung. */
	private static $aktionen = array(
		'activated_plugin'         => 'Plugin aktiviert',
		'deactivated_plugin'       => 'Plugin deaktiviert',
		'switch_theme'             => 'Theme gewechselt',
		'user_register'            => 'Benutzer angelegt',
		'delete_user'              => 'Benutzer gelöscht',
		'set_user_role'            => 'Benutzerrolle geändert',
		'upgrader_process_complete' => 'Update abgeschlossen',
	);

	/**
	 * Singleton.
	 *
	 * @return Klassenregeln
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Hooks registrieren.
	 */
	public function register() {
		if ( self::deaktiviert() || 'off' === Settings::get( 'klassen_mode' ) ) {
			return;
		}

		add_action( 'admin_init', array( $this, 'backend' ), 1 );
		add_filter( 'rest_pre_dispatch', array( $this, 'rest' ), 10, 3 );
		foreach ( self::$aktionen as $hook => $message ) {
			add_action( $hook, array( $this, 'admin_aktion' ), 10, 0 );
		}
	}

	/**
	 * Ob Notaus-Schalter, CLI oder Cron aktiv ist.
	 *
	 * @return bool
	 */
	private static function deaktiviert() {
		return ( defined( 'FGS_DISABLE' ) && FGS_DISABLE )
			|| ( defined( 'FGS_DISABLE_FIREWALL' ) && FGS_DISABLE_FIREWALL )
			|| ( defined( 'WP_CLI' ) && WP_CLI )
			|| ( defined( 'DOING_CRON' ) && DOING_CRON )
			|| ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() );
	}

	/**
	 * Reine Backend-Prüfung.
	 *
	 * @param array  $user_caps Fähigkeiten; logged_in=false markiert einen Gast.
	 * @param string $script    Aufgerufene Backend-Datei oder URI.
	 * @return string|null Regel-ID oder null.
	 */
	public static function pruefe_backend( $user_caps, $script ) {
		$user_caps = (array) $user_caps;
		if ( empty( $user_caps ) || ( array_key_exists( 'logged_in', $user_caps ) && ! $user_caps['logged_in'] ) ) {
			return null;
		}
		if ( ! empty( $user_caps['manage_options'] ) || ! empty( $user_caps['edit_posts'] ) || ! empty( $user_caps['manage_woocommerce'] ) ) {
			return null;
		}

		$path = (string) wp_parse_url( (string) $script, PHP_URL_PATH );
		$file = basename( $path );
		if ( in_array( $file, array( 'admin-ajax.php', 'admin-post.php' ), true ) ) {
			return null;
		}
		return 'K1';
	}

	/**
	 * Reine REST-Prüfung.
	 *
	 * @param array  $user_caps Fähigkeiten; logged_in=false markiert einen Gast.
	 * @param string $method    HTTP-Methode.
	 * @param string $route     REST-Route.
	 * @return string|null Regel-ID oder null.
	 */
	public static function pruefe_rest( $user_caps, $method, $route ) {
		$user_caps = (array) $user_caps;
		if ( empty( $user_caps ) || ( array_key_exists( 'logged_in', $user_caps ) && ! $user_caps['logged_in'] ) ) {
			return null;
		}
		if ( ! empty( $user_caps['manage_options'] ) || ! empty( $user_caps['edit_posts'] ) || ! empty( $user_caps['manage_woocommerce'] ) ) {
			return null;
		}
		if ( ! in_array( strtoupper( (string) $method ), array( 'POST', 'PUT', 'PATCH', 'DELETE' ), true ) ) {
			return null;
		}
		$route = '/' . ltrim( (string) $route, '/' );
		foreach ( array( '/wc/store/', '/royals/v1/' ) as $frei ) { // Öffentliche Shop-Routen, die auch Kunden nutzen (Warenkorb, Widerruf, Zähler).
			if ( 0 === strpos( $route, $frei ) ) {
				return null;
			}
		}
		return 'K2';
	}

	/**
	 * Fähigkeiten des aktuellen Benutzers für die reinen Prüffunktionen.
	 *
	 * @return array
	 */
	private function aktuelle_caps() {
		return array(
			'logged_in'         => function_exists( 'is_user_logged_in' ) && is_user_logged_in(),
			'manage_options'    => current_user_can( 'manage_options' ),
			'edit_posts'        => current_user_can( 'edit_posts' ),
			'manage_woocommerce' => current_user_can( 'manage_woocommerce' ),
		);
	}

	/**
	 * Backend-Aufruf prüfen (admin_init Priorität 1, nach der Sitzungsauthentifizierung).
	 */
	public function backend() {
		if ( self::deaktiviert() || 'off' === Settings::get( 'klassen_mode' ) || ! is_admin() ) {
			return;
		}
		$rule = self::pruefe_backend( $this->aktuelle_caps(), isset( $_SERVER['SCRIPT_FILENAME'] ) ? wp_unslash( $_SERVER['SCRIPT_FILENAME'] ) : '' );
		if ( null !== $rule ) {
			$this->handle_regel( $rule );
		}
	}

	/**
	 * REST-Schreibzugriff prüfen.
	 *
	 * @param mixed           $result Bereits erzeugtes Ergebnis.
	 * @param \WP_REST_Server $server REST-Server.
	 * @param \WP_REST_Request $request REST-Anfrage.
	 * @return mixed
	 */
	public function rest( $result, $server, $request ) {
		if ( null !== $result || self::deaktiviert() || 'off' === Settings::get( 'klassen_mode' ) ) {
			return $result;
		}
		$rule = self::pruefe_rest( $this->aktuelle_caps(), $request->get_method(), $request->get_route() );
		if ( null === $rule ) {
			return $result;
		}
		$this->handle_regel( $rule );
		if ( 'protect' === Settings::get( 'klassen_mode' ) ) {
			return new \WP_Error( 'rest_forbidden', 'Sie dürfen diese REST-Anfrage nicht ausführen.', array( 'status' => 403 ) );
		}
		return $result;
	}

	/**
	 * Regel protokollieren und je nach Modus reagieren.
	 *
	 * @param string $rule Regel-ID.
	 */
	private function handle_regel( $rule ) {
		$mode = Settings::get( 'klassen_mode' );
		if ( ! in_array( $mode, array( 'learning', 'protect' ), true ) ) {
			return;
		}
		$desc = 'K1' === $rule ? 'Kunde ruft Backend auf' : 'Kunde sendet REST-Schreibanfrage';
		Log::add( 'klasse_learn', sprintf( 'Regel %s (%s) würde blockieren', $rule, $desc ), array( 'severity' => Log::INFO, 'user_id' => get_current_user_id(), 'data' => array( 'regel' => $rule ) ) );

		if ( 'protect' !== $mode ) {
			return;
		}
		if ( 'K1' === $rule ) {
			$target = function_exists( 'wc_get_page_permalink' ) ? wc_get_page_permalink( 'myaccount' ) : '';
			wp_safe_redirect( $target ? $target : home_url() );
			exit;
		}
	}

	/**
	 * Admin-Aktion ohne Objekt- oder Formulardaten protokollieren.
	 */
	public function admin_aktion() {
		if ( self::deaktiviert() || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		$hook = current_filter();
		if ( isset( self::$aktionen[ $hook ] ) ) {
			Log::add( 'admin_aktion', self::$aktionen[ $hook ], array( 'severity' => Log::INFO ) );
		}
	}
}
