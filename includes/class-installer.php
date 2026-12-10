<?php
/**
 * Aktivierung, Datenbank-Schema und Upgrades.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Installer.
 */
class Installer {

	/**
	 * Plugin-Aktivierung.
	 *
	 * @param bool $network_wide Netzwerkweit aktiviert.
	 */
	public static function activate( $network_wide = false ) {
		if ( is_multisite() && $network_wide ) {
			foreach ( get_sites( array( 'fields' => 'ids', 'number' => 0 ) ) as $blog_id ) {
				switch_to_blog( $blog_id );
				self::install();
				restore_current_blog();
			}
			return;
		}
		self::install();
	}

	/**
	 * Deaktivierung: Cronjobs entfernen.
	 */
	public static function deactivate() {
		wp_clear_scheduled_hook( 'fgs_daily_maintenance' );
		wp_clear_scheduled_hook( 'fgs_hourly_maintenance' );
	}

	/**
	 * Prüft bei jedem Laden, ob ein Schema-Upgrade nötig ist.
	 */
	public static function maybe_upgrade() {
		if ( get_option( 'fgs_db_version' ) !== FGS_DB_VERSION ) {
			self::install();
		}
	}

	/**
	 * Legt Tabellen, Optionen und Cronjobs an.
	 */
	public static function install() {
		global $wpdb;
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		$charset = $wpdb->get_charset_collate();
		$p       = $wpdb->prefix;

		$sql = "CREATE TABLE {$p}fgs_log (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  created int(10) unsigned NOT NULL,
  event varchar(40) NOT NULL,
  severity tinyint(3) unsigned NOT NULL DEFAULT 1,
  ip varchar(45) NOT NULL DEFAULT '',
  user_id bigint(20) unsigned NOT NULL DEFAULT 0,
  username varchar(60) NOT NULL DEFAULT '',
  klasse varchar(12) NOT NULL DEFAULT '',
  land char(2) NOT NULL DEFAULT '',
  message varchar(255) NOT NULL DEFAULT '',
  uri varchar(255) NOT NULL DEFAULT '',
  data text NULL,
  PRIMARY KEY  (id),
  KEY created (created),
  KEY event (event),
  KEY ip (ip),
  KEY klasse (klasse),
  KEY land (land)
) $charset;
CREATE TABLE {$p}fgs_blocks (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  ip varchar(64) NOT NULL,
  is_range tinyint(1) unsigned NOT NULL DEFAULT 0,
  reason varchar(40) NOT NULL DEFAULT 'manual',
  note varchar(255) NOT NULL DEFAULT '',
  created int(10) unsigned NOT NULL,
  expires int(10) unsigned NOT NULL DEFAULT 0,
  hits int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  KEY ip (ip),
  KEY expires (expires)
) $charset;
CREATE TABLE {$p}fgs_counters (
  ckey char(40) NOT NULL,
  cnt int(10) unsigned NOT NULL DEFAULT 0,
  expires int(10) unsigned NOT NULL,
  PRIMARY KEY  (ckey),
  KEY expires (expires)
) $charset;
CREATE TABLE {$p}fgs_passkeys (
  id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
  user_id bigint(20) unsigned NOT NULL,
  credential_hash char(64) NOT NULL,
  credential_id text NOT NULL,
  public_key text NOT NULL,
  alg smallint(6) NOT NULL,
  sign_count int(10) unsigned NOT NULL DEFAULT 0,
  name varchar(100) NOT NULL DEFAULT '',
  transports varchar(100) NOT NULL DEFAULT '',
  aaguid char(36) NOT NULL DEFAULT '',
  backup_eligible tinyint(1) unsigned NOT NULL DEFAULT 0,
  created int(10) unsigned NOT NULL,
  last_used int(10) unsigned NOT NULL DEFAULT 0,
  PRIMARY KEY  (id),
  UNIQUE KEY credential_hash (credential_hash),
  KEY user_id (user_id)
) $charset;";

		dbDelta( $sql );

		if ( false === get_option( Settings::OPTION ) ) {
			add_option( Settings::OPTION, Settings::defaults(), '', true );
		}

		update_option( 'fgs_db_version', FGS_DB_VERSION, true );

		if ( ! wp_next_scheduled( 'fgs_daily_maintenance' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'fgs_daily_maintenance' );
		}
		if ( ! wp_next_scheduled( 'fgs_hourly_maintenance' ) ) {
			wp_schedule_event( time() + 300, 'hourly', 'fgs_hourly_maintenance' );
		}
	}
}
