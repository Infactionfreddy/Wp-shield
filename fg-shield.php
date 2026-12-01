<?php
/**
 * Plugin Name:       FG Shield – Firewall, 2FA & Passkeys
 * Description:       Web Application Firewall, Brute-Force-Schutz, Zwei-Faktor-Anmeldung (TOTP, E-Mail-OTP, Backup-Codes), Passkeys (WebAuthn), Audit-Log und Härtung für WordPress und WooCommerce.
 * Version:           1.0.2
 * Requires at least: 6.2
 * Requires PHP:      7.4
 * Author:            FG Production
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       fg-shield
 * Domain Path:       /languages
 * Update URI:        https://github.com/Infactionfreddy/Wp-shield
 *
 * @package FGShield
 */

defined( 'ABSPATH' ) || exit;

if ( defined( 'FGS_VERSION' ) ) {
	// Bereits geladen (z. B. über den MU-Loader).
	return;
}

define( 'FGS_VERSION', '1.0.2' );
define( 'FGS_DB_VERSION', '1' );
// Beim Laden über den MU-Loader den nicht aufgelösten Pfad nutzen (korrekte Hooks/URLs auch bei Symlinks).
define( 'FGS_FILE', defined( 'FGS_LOADER_FILE' ) ? FGS_LOADER_FILE : __FILE__ );
define( 'FGS_DIR', __DIR__ . '/' );
define( 'FGS_URL', plugin_dir_url( FGS_FILE ) );

if ( version_compare( PHP_VERSION, '7.4', '<' ) || ! function_exists( 'openssl_verify' ) ) {
	add_action(
		'admin_notices',
		static function () {
			echo '<div class="notice notice-error"><p>FG Shield benötigt PHP 7.4+ mit OpenSSL-Erweiterung und ist deaktiviert.</p></div>';
		}
	);
	return;
}

spl_autoload_register(
	static function ( $class ) {
		$prefix = 'FGShield\\';
		if ( 0 !== strpos( $class, $prefix ) ) {
			return;
		}
		$name = strtolower( str_replace( '_', '-', substr( $class, strlen( $prefix ) ) ) );
		$file = FGS_DIR . 'includes/class-' . $name . '.php';
		if ( is_readable( $file ) ) {
			require_once $file;
		}
	}
);

register_activation_hook( FGS_FILE, array( 'FGShield\\Installer', 'activate' ) );
register_deactivation_hook( FGS_FILE, array( 'FGShield\\Installer', 'deactivate' ) );

// Die Firewall läuft so früh wie möglich – noch bevor andere Plugins ihre Hooks registrieren.
FGShield\Plugin::instance()->boot();
