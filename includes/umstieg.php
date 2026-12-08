<?php
/**
 * Umstieg von „FG Shield“ (Ordner fg-shield) auf „WP Firewall & Anmeldeschutz“ (Ordner wp-firewall).
 *
 * Die Firewall darf dabei nie aus sein: Erst läuft der neue Frühstart-Loader, dann wird das alte Plugin abgemeldet,
 * dann der alte Loader entfernt, zuletzt der alte Ordner. Scheitert der erste Schritt, bleibt alles beim Alten.
 * Einstellungen (fgs_settings), Tabellen, 2FA-Daten und Passkeys werden nie angefasst.
 */

defined( 'ABSPATH' ) || exit;

if ( ! function_exists( 'wp_firewall_umstieg' ) ) {

	/**
	 * @return bool true, wenn der Umstieg durchgelaufen ist; false, wenn er (ohne Schaden) abgebrochen wurde.
	 */
	function wp_firewall_umstieg(): bool {
		$neu_basename = defined( 'WP_FIREWALL_DATEI' ) ? basename( dirname( WP_FIREWALL_DATEI ) ) . '/' . basename( WP_FIREWALL_DATEI ) : 'wp-firewall/wp-firewall.php';
		$alt_basename = 'fg-shield/fg-shield.php';
		$mu           = WPMU_PLUGIN_DIR;
		$neu_loader   = $mu . '/wp-firewall-loader.php';
		$alt_loader   = $mu . '/fg-shield-loader.php';
		$fehler       = static function ( $text ) {
			update_option( 'wp_firewall_umstieg_fehler', $text, false );
			return false;
		};

		// 1) Neuen Loader schreiben, zurücklesen und prüfen. Erst danach wird irgendetwas am alten Stand geändert.
		$vorlage = (string) @file_get_contents( dirname( __DIR__ ) . '/mu-loader/wp-firewall-loader.php' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$inhalt  = str_replace( '__FGS_PLUGIN_BASENAME__', $neu_basename, $vorlage );
		if ( '' === $vorlage || false === strpos( $inhalt, "'" . $neu_basename . "'" ) || ! is_readable( WP_PLUGIN_DIR . '/' . $neu_basename ) ) {
			return $fehler( 'Die Vorlage des Frühstart-Loaders oder das neue Plugin ist nicht lesbar.' );
		}
		if ( ! is_dir( $mu ) ) {
			wp_mkdir_p( $mu );
		}
		$tmp = $mu . '/.wp-firewall-loader.tmp';
		// Atomar: erst in eine Hilfsdatei, dann umbenennen – nie ein halber Loader im mu-plugins-Ordner.
		if ( ! is_dir( $mu ) || false === @file_put_contents( $tmp, $inhalt ) || ! @rename( $tmp, $neu_loader ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions
			@unlink( $tmp ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			return $fehler( 'Der neue Frühstart-Loader konnte nicht in ' . $mu . ' geschrieben werden. FG Shield bleibt aktiv.' );
		}
		if ( @file_get_contents( $neu_loader ) !== $inhalt ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
			return $fehler( 'Der neue Frühstart-Loader ist nach dem Schreiben nicht lesbar. FG Shield bleibt aktiv.' );
		}
		delete_option( 'wp_firewall_umstieg_fehler' );
		do_action( 'wp_firewall_umstieg_schritt', 'loader_neu' );

		// 2) Altes Plugin abmelden, ohne Deaktivierungs-Hook (der würde die Cron-Termine löschen). Das neue steht vorher schon in der Liste.
		$liste = array_values( array_diff( (array) get_option( 'active_plugins', array() ), array( $alt_basename ) ) );
		if ( ! in_array( $neu_basename, $liste, true ) ) {
			$liste[] = $neu_basename;
		}
		update_option( 'active_plugins', $liste );
		if ( is_multisite() ) {
			$netz = (array) get_site_option( 'active_sitewide_plugins', array() );
			if ( isset( $netz[ $alt_basename ] ) ) {
				$netz[ $neu_basename ] = $netz[ $alt_basename ];
				unset( $netz[ $alt_basename ] );
				update_site_option( 'active_sitewide_plugins', $netz );
			}
		}
		do_action( 'wp_firewall_umstieg_schritt', 'deaktiviert' );

		// 3) Alten Loader löschen.
		if ( file_exists( $alt_loader ) ) {
			wp_delete_file( $alt_loader );
		}
		do_action( 'wp_firewall_umstieg_schritt', 'loader_alt_weg' );

		// 4) Alten Ordner löschen (ohne uninstall.php). Die Übernahme deaktiviert nur, was noch aktiv ist – hier ist nichts mehr aktiv.
		wp_plugin_uebernahme( 'fg-shield' );
		do_action( 'wp_firewall_umstieg_schritt', 'ordner_weg' );
		return true;
	}

	add_action(
		'admin_notices',
		static function () {
			$text = get_option( 'wp_firewall_umstieg_fehler' );
			if ( $text && current_user_can( 'manage_options' ) ) {
				echo '<div class="notice notice-error"><p><strong>WP Firewall:</strong> ' . esc_html( 'Umstieg von FG Shield nicht abgeschlossen. ' . $text ) . '</p></div>';
			}
		}
	);
}
