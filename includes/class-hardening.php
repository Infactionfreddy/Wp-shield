<?php
/**
 * Härtung: Sicherheits-Header, Versionsverschleierung, Datei-Editor, Upload-Schutz.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Hardening.
 */
class Hardening {

	/**
	 * Instanz.
	 *
	 * @var Hardening|null
	 */
	private static $instance = null;

	/**
	 * Singleton.
	 *
	 * @return Hardening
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
		if ( Settings::get( 'headers_enabled' ) ) {
			add_action( 'send_headers', array( $this, 'headers' ) );
			add_action( 'login_init', array( $this, 'headers' ) );
			add_action( 'admin_init', array( $this, 'headers' ) );
		}
		if ( Settings::get( 'hide_wp_version' ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
			add_filter( 'style_loader_src', array( $this, 'strip_version' ), 9999 );
			add_filter( 'script_loader_src', array( $this, 'strip_version' ), 9999 );
		}
		if ( Settings::get( 'disable_file_editor' ) ) {
			add_filter( 'map_meta_cap', array( $this, 'deny_file_edit' ), 10, 2 );
		}
	}

	/**
	 * Sicherheits-Header.
	 */
	public function headers() {
		if ( headers_sent() ) {
			return;
		}
		$headers = array(
			'X-Content-Type-Options' => 'nosniff',
			'X-Frame-Options'        => 'SAMEORIGIN',
			'Referrer-Policy'        => 'strict-origin-when-cross-origin',
			// "payment" bewusst nicht eingeschränkt: Stripe/PayPal (Apple Pay, Google Pay) laufen in fremden iframes.
			'Permissions-Policy'     => 'camera=(), microphone=(), geolocation=(), usb=(), publickey-credentials-get=(self), publickey-credentials-create=(self)',
		);
		if ( Settings::get( 'hsts_enabled' ) && is_ssl() ) {
			$headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains';
		}
		foreach ( apply_filters( 'fgs_security_headers', $headers ) as $name => $value ) {
			header( $name . ': ' . $value );
		}
		header_remove( 'X-Powered-By' );
	}

	/**
	 * ?ver=<WP-Version> aus Asset-URLs entfernen (andere Versionen bleiben für Cache-Busting).
	 *
	 * @param string $src URL.
	 * @return string
	 */
	public function strip_version( $src ) {
		global $wp_version;
		if ( $src && false !== strpos( $src, 'ver=' . $wp_version ) ) {
			$src = remove_query_arg( 'ver', $src );
		}
		return $src;
	}

	/**
	 * Theme-/Plugin-Editor sperren.
	 *
	 * @param array  $caps Benötigte Rechte.
	 * @param string $cap  Geprüftes Recht.
	 * @return array
	 */
	public function deny_file_edit( $caps, $cap ) {
		if ( in_array( $cap, array( 'edit_themes', 'edit_plugins', 'edit_files' ), true ) ) {
			$caps[] = 'do_not_allow';
		}
		return $caps;
	}
}
