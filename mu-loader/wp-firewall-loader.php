<?php
/**
 * Plugin Name: WP Firewall – Frühstart-Loader
 * Description: Lädt die WP-Firewall vor allen regulären Plugins. Wird von WP Firewall & Anmeldeschutz verwaltet (Werkzeuge → Frühstart-Loader).
 * Version:     1.1.0
 * Author:      infactionfreddy
 * Author URI:  https://github.com/Infactionfreddy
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
	// Nur laden, wenn WP Firewall aktiv ist – Deaktivieren im Backend bleibt damit wirksam.
	if ( in_array( $basename, $active, true ) || isset( $network[ $basename ] ) ) {
		// Beim Umstieg läuft kurz noch der alte Loader (definiert die Konstante schon).
		defined( 'FGS_LOADER_FILE' ) || define( 'FGS_LOADER_FILE', $file );
		require_once $file;
	}
} )();
