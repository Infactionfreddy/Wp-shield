<?php
/**
 * Deinstallation.
 *
 * @package FGShield
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

// MU-Loader immer entfernen.
foreach ( array( 'wp-firewall-loader.php', 'fg-shield-loader.php' ) as $fgs_loader ) {
	if ( defined( 'WPMU_PLUGIN_DIR' ) && file_exists( WPMU_PLUGIN_DIR . '/' . $fgs_loader ) ) {
		wp_delete_file( WPMU_PLUGIN_DIR . '/' . $fgs_loader );
	}
}

$fgs_settings = get_option( 'fgs_settings', array() );
$fgs_delete   = ! empty( $fgs_settings['delete_data_on_uninstall'] );

wp_clear_scheduled_hook( 'fgs_daily_maintenance' );
wp_clear_scheduled_hook( 'fgs_hourly_maintenance' );

/**
 * Daten einer Site entfernen.
 */
function fgs_uninstall_site() {
	global $wpdb;
	$settings = get_option( 'fgs_settings', array() );
	if ( empty( $settings['delete_data_on_uninstall'] ) ) {
		return;
	}

	foreach ( array( 'fgs_log', 'fgs_blocks', 'fgs_counters', 'fgs_passkeys' ) as $table ) {
		$wpdb->query( "DROP TABLE IF EXISTS {$wpdb->prefix}{$table}" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
	}
	foreach ( array( 'fgs_settings', 'fgs_db_version', 'fgs_htaccess_baseline', 'fgs_htaccess_status', 'fgs_htaccess_history' ) as $opt ) {
		delete_option( $opt );
	}
	$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE '\_transient\_fgs\_%' OR option_name LIKE '\_transient\_timeout\_fgs\_%'" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery

	// Verwaltete .htaccess-Blöcke entfernen.
	require_once ABSPATH . 'wp-admin/includes/misc.php';
	require_once ABSPATH . 'wp-admin/includes/file.php';
	$uploads = wp_upload_dir( null, false );
	foreach ( array( get_home_path() . '.htaccess', trailingslashit( $uploads['basedir'] ) . '.htaccess' ) as $file ) {
		if ( file_exists( $file ) && is_writable( $file ) && false !== strpos( (string) file_get_contents( $file ), '# BEGIN FG Shield' ) ) { // phpcs:ignore
			insert_with_markers( $file, 'FG Shield', array() );
		}
	}
}

if ( is_multisite() ) {
	foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $blog_id ) {
		switch_to_blog( $blog_id );
		fgs_uninstall_site();
		restore_current_blog();
	}
} else {
	fgs_uninstall_site();
}

// Benutzer-Metadaten (netzwerkweit) nur bei vollständiger Löschung.
if ( $fgs_delete ) {
	global $wpdb;
	$wpdb->query( "DELETE FROM {$wpdb->usermeta} WHERE meta_key IN ('fgs_totp_secret','fgs_totp_last','fgs_email_otp','fgs_backup_codes','fgs_trusted_devices','fgs_tfa_grace_until','fgs_webauthn_handle')" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
}
