<?php
/**
 * Plugin Name: FG Shield – Frühstart-Loader
 * Description: Lädt die FG-Shield-Firewall vor allen regulären Plugins. Wird von FG Shield verwaltet (Werkzeuge → Frühstart-Loader).
 * Version:     1.0.0
 * Author:      FG Production
 *
 * @package FGShield
 */

defined( 'ABSPATH' ) || exit;

( static function () {
	$basename = '__FGS_PLUGIN_BASENAME__';
	$file     = WP_PLUGIN_DIR . '/' . $basename;
	if ( ! is_readable( $file ) ) {
		return;
	}
	$active  = (array) get_option( 'active_plugins', array() );
	$network = is_multisite() ? (array) get_site_option( 'active_sitewide_plugins', array() ) : array();
	// Nur laden, wenn FG Shield aktiv ist – Deaktivieren im Backend bleibt damit wirksam.
	if ( in_array( $basename, $active, true ) || isset( $network[ $basename ] ) ) {
		define( 'FGS_LOADER_FILE', $file );
		require_once $file;
	}
} )();
