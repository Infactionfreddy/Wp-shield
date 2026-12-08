<?php
/**
 * Gemeinsamer Menüpunkt „Sicherheit“ für WP Firewall und WP CVE-Check (gleiche Datei in beiden Plugins).
 */

defined( 'ABSPATH' ) || exit;

if ( ! function_exists( 'wp_sicherheit_menue' ) ) {

	/**
	 * Legt den Hauptpunkt „Sicherheit“ einmal an und gibt seinen Slug zurück (Parent für Untermenüs).
	 * Wer zuerst lädt, legt ihn an; das zweite Plugin findet ihn schon vor.
	 */
	function wp_sicherheit_menue(): string {
		if ( empty( $GLOBALS['admin_page_hooks']['wp-sicherheit'] ) ) {
			add_menu_page( 'Sicherheit', 'Sicherheit', 'manage_options', 'wp-sicherheit', '', 'dashicons-shield', 80 );
			// WordPress legt beim ersten Untermenü einen leeren Doppelgänger des Hauptpunkts an; ohne ihn führt der Klick auf „Sicherheit“ zur ersten echten Seite.
			add_action(
				'admin_menu',
				static function () {
					global $submenu;
					if ( isset( $submenu['wp-sicherheit'][0][2] ) && 'wp-sicherheit' === $submenu['wp-sicherheit'][0][2] && count( $submenu['wp-sicherheit'] ) > 1 ) {
						array_shift( $submenu['wp-sicherheit'] );
					}
				},
				999
			);
		}
		return 'wp-sicherheit';
	}
}
