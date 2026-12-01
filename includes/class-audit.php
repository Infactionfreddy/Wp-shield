<?php
/**
 * Audit-Trail sicherheitsrelevanter Änderungen.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Audit.
 */
class Audit {

	/**
	 * Instanz.
	 *
	 * @var Audit|null
	 */
	private static $instance = null;

	/**
	 * Singleton.
	 *
	 * @return Audit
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
		add_action( 'set_user_role', array( $this, 'role_changed' ), 10, 3 );
		add_action( 'user_register', array( $this, 'user_created' ) );
		add_action( 'delete_user', array( $this, 'user_deleted' ) );
		add_action( 'activated_plugin', array( $this, 'plugin_activated' ) );
		add_action( 'deactivated_plugin', array( $this, 'plugin_deactivated' ) );
		add_action( 'after_password_reset', array( $this, 'password_reset' ) );
		add_action( 'update_option_' . Settings::OPTION, array( $this, 'settings_changed' ), 10, 2 );
	}

	/**
	 * Rollenwechsel (kritisch bei Administrator).
	 *
	 * @param int    $user_id   Benutzer.
	 * @param string $role      Neue Rolle.
	 * @param array  $old_roles Alte Rollen.
	 */
	public function role_changed( $user_id, $role, $old_roles ) {
		$user = get_userdata( $user_id );
		Log::add(
			'role_changed',
			sprintf( '%s: %s → %s', $user ? $user->user_login : $user_id, implode( ',', (array) $old_roles ), $role ),
			array(
				'severity' => 'administrator' === $role ? Log::CRITICAL : Log::WARNING,
				'data'     => array( 'target' => $user_id ),
			)
		);
	}

	/**
	 * Neuer Benutzer.
	 *
	 * @param int $user_id Benutzer.
	 */
	public function user_created( $user_id ) {
		$user  = get_userdata( $user_id );
		$roles = $user ? implode( ',', $user->roles ) : '';
		// Kunden-Registrierungen im Shop nur als Info, alles andere als Warnung.
		$sev = ( 'customer' === $roles || 'subscriber' === $roles ) ? Log::INFO : Log::WARNING;
		Log::add( 'user_created', sprintf( '%s (%s)', $user ? $user->user_login : $user_id, $roles ), array( 'severity' => $sev ) );
	}

	/**
	 * Benutzer gelöscht.
	 *
	 * @param int $user_id Benutzer.
	 */
	public function user_deleted( $user_id ) {
		$user = get_userdata( $user_id );
		Log::add( 'user_deleted', $user ? $user->user_login : (string) $user_id, array( 'severity' => Log::WARNING ) );
	}

	/**
	 * Plugin aktiviert.
	 *
	 * @param string $plugin Plugin.
	 */
	public function plugin_activated( $plugin ) {
		Log::add( 'plugin_activated', $plugin, array( 'severity' => Log::WARNING ) );
	}

	/**
	 * Plugin deaktiviert.
	 *
	 * @param string $plugin Plugin.
	 */
	public function plugin_deactivated( $plugin ) {
		Log::add( 'plugin_deactivated', $plugin, array( 'severity' => plugin_basename( FGS_FILE ) === $plugin ? Log::CRITICAL : Log::WARNING ) );
	}

	/**
	 * Passwort zurückgesetzt.
	 *
	 * @param \WP_User $user Benutzer.
	 */
	public function password_reset( $user ) {
		Log::add( 'password_reset', $user->user_login, array( 'user_id' => $user->ID, 'username' => $user->user_login ) );
	}

	/**
	 * Plugin-Einstellungen geändert.
	 *
	 * @param array $old Alt.
	 * @param array $new Neu.
	 */
	public function settings_changed( $old, $new ) {
		$diff = array();
		foreach ( (array) $new as $k => $v ) {
			if ( ! isset( $old[ $k ] ) || $old[ $k ] !== $v ) {
				$diff[ $k ] = is_array( $v ) ? implode( ',', $v ) : $v;
			}
		}
		if ( $diff ) {
			Log::add( 'settings_changed', 'Geändert: ' . implode( ', ', array_keys( $diff ) ), array( 'severity' => Log::WARNING, 'data' => $diff ) );
		}
	}
}
