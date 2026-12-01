<?php
/**
 * .htaccess-Kontrolle: Integritätsüberwachung, Malware-Muster, Diff, Freigabe,
 * Wiederherstellung mit automatischem Rollback und verwalteter Härtungsblock.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Htaccess.
 */
class Htaccess {

	const OPT_BASELINE = 'fgs_htaccess_baseline';
	const OPT_STATUS   = 'fgs_htaccess_status';
	const OPT_HISTORY  = 'fgs_htaccess_history';
	const MARKER       = 'FG Shield';
	const MAX_SIZE     = 262144;

	/**
	 * Überwachte Dateien.
	 *
	 * @return array key => [label, path]
	 */
	public static function files() {
		$root    = self::home_path() . '.htaccess';
		$uploads = wp_upload_dir( null, false );
		$files   = array(
			'root'    => array( 'label' => 'WordPress-Hauptverzeichnis', 'path' => $root ),
			'uploads' => array( 'label' => 'Upload-Verzeichnis', 'path' => trailingslashit( $uploads['basedir'] ) . '.htaccess' ),
			'content' => array( 'label' => 'wp-content', 'path' => trailingslashit( WP_CONTENT_DIR ) . '.htaccess' ),
			'admin'   => array( 'label' => 'wp-admin', 'path' => ABSPATH . 'wp-admin/.htaccess' ),
		);
		return apply_filters( 'fgs_htaccess_files', $files );
	}

	/**
	 * Wertet der Webserver .htaccess überhaupt aus?
	 *
	 * @return bool
	 */
	public static function server_supports_htaccess() {
		global $is_apache;
		$software = isset( $_SERVER['SERVER_SOFTWARE'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ) ) : '';
		return ! empty( $is_apache ) || false !== strpos( $software, 'litespeed' ) || false !== strpos( $software, 'apache' );
	}

	/**
	 * WordPress-Wurzel (wie get_home_path(), ohne wp-admin-Include).
	 *
	 * @return string
	 */
	private static function home_path() {
		if ( ! function_exists( 'get_home_path' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		return trailingslashit( get_home_path() );
	}

	/**
	 * Momentaufnahme einer Datei.
	 *
	 * @param string $path Pfad.
	 * @return array
	 */
	public static function snapshot( $path ) {
		clearstatcache( true, $path );
		if ( ! file_exists( $path ) ) {
			return array( 'exists' => false, 'hash' => '', 'content' => '', 'size' => 0, 'mtime' => 0, 'perms' => '' );
		}
		$content = (string) file_get_contents( $path, false, null, 0, self::MAX_SIZE ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		return array(
			'exists'  => true,
			'hash'    => hash( 'sha256', $content ),
			'content' => $content,
			'size'    => (int) filesize( $path ),
			'mtime'   => (int) filemtime( $path ),
			'perms'   => substr( sprintf( '%o', fileperms( $path ) ), -4 ),
		);
	}

	/**
	 * Prüft alle Dateien gegen die Freigabe (Baseline).
	 *
	 * @param bool $notify E-Mail bei neuen Abweichungen.
	 * @return array Status je Datei.
	 */
	public static function check( $notify = true ) {
		$baseline = get_option( self::OPT_BASELINE, array() );
		$baseline = is_array( $baseline ) ? $baseline : array();
		$prev     = get_option( self::OPT_STATUS, array() );
		$status   = array( 'checked' => time(), 'files' => array() );
		$changed  = array();
		$dirty    = false;

		foreach ( self::files() as $key => $file ) {
			$snap = self::snapshot( $file['path'] );

			// Erste Prüfung: aktuellen Stand als Freigabe übernehmen.
			if ( ! isset( $baseline[ $key ] ) ) {
				$baseline[ $key ] = self::baseline_entry( $snap, 0, 'Erstaufnahme' );
				$dirty            = true;
				if ( $snap['exists'] ) {
					Log::add( 'htaccess_baseline', sprintf( '.htaccess (%s) als Referenz übernommen', $file['label'] ), array( 'user_id' => 0 ) );
				}
			}

			$base  = $baseline[ $key ];
			$state = 'ok';
			if ( ! $snap['exists'] && ! $base['exists'] ) {
				$state = 'absent';
			} elseif ( $snap['exists'] && ! $base['exists'] ) {
				$state = 'new';
			} elseif ( ! $snap['exists'] && $base['exists'] ) {
				$state = 'missing';
			} elseif ( $snap['hash'] !== $base['hash'] ) {
				$state = 'changed';
			}

			// Reine Änderungen im "# BEGIN WordPress"-Block (Permalinks gespeichert) automatisch freigeben.
			if ( 'changed' === $state && self::only_wordpress_block_changed( $base['content'], $snap['content'] ) ) {
				self::push_history( $key, $base );
				$baseline[ $key ] = self::baseline_entry( $snap, 0, 'Automatisch: WordPress-Rewrite-Block' );
				$dirty            = true;
				$state            = 'ok';
				Log::add( 'htaccess_auto', sprintf( '.htaccess (%s): Änderung im WordPress-Block automatisch freigegeben', $file['label'] ), array( 'user_id' => 0 ) );
			}

			$findings = $snap['exists'] ? self::scan( $snap['content'] ) : array();
			$perm_ok  = ! $snap['exists'] || ! ( octdec( $snap['perms'] ) & 0002 );

			$status['files'][ $key ] = array(
				'label'    => $file['label'],
				'path'     => $file['path'],
				'state'    => $state,
				'hash'     => $snap['hash'],
				'mtime'    => $snap['mtime'],
				'size'     => $snap['size'],
				'perms'    => $snap['perms'],
				'perm_ok'  => $perm_ok,
				'findings' => $findings,
			);

			if ( in_array( $state, array( 'new', 'missing', 'changed' ), true ) ) {
				$prev_hash = isset( $prev['files'][ $key ]['hash'] ) ? $prev['files'][ $key ]['hash'] : null;
				$prev_st   = isset( $prev['files'][ $key ]['state'] ) ? $prev['files'][ $key ]['state'] : null;
				if ( $prev_hash !== $snap['hash'] || $prev_st !== $state ) {
					$changed[ $key ] = $status['files'][ $key ];
					Log::add(
						'htaccess_changed',
						sprintf( '.htaccess (%s): %s', $file['label'], self::state_label( $state ) ),
						array(
							'severity' => $findings ? Log::CRITICAL : Log::WARNING,
							'user_id'  => 0,
							'data'     => array( 'path' => $file['path'], 'findings' => count( $findings ) ),
						)
					);
				}
			}
		}

		if ( $dirty ) {
			update_option( self::OPT_BASELINE, $baseline, false );
		}
		update_option( self::OPT_STATUS, $status, false );

		if ( $notify && $changed && Settings::get( 'htaccess_email' ) ) {
			self::notify( $changed );
		}
		return $status;
	}

	/**
	 * Gecachter Status (prüft neu, wenn älter als $max_age).
	 *
	 * @param int $max_age Sekunden.
	 * @return array
	 */
	public static function status( $max_age = 300 ) {
		$status = get_option( self::OPT_STATUS, array() );
		if ( empty( $status['checked'] ) || time() - (int) $status['checked'] > $max_age ) {
			$status = self::check( true );
		}
		return $status;
	}

	/**
	 * Anzahl offener Abweichungen (für Menü-Badge / Hinweise).
	 *
	 * @return int
	 */
	public static function open_issues() {
		$status = get_option( self::OPT_STATUS, array() );
		$n      = 0;
		foreach ( isset( $status['files'] ) ? $status['files'] : array() as $f ) {
			$serious = array_filter(
				isset( $f['findings'] ) ? (array) $f['findings'] : array(),
				static function ( $x ) {
					return $x['severity'] >= 2;
				}
			);
			if ( in_array( $f['state'], array( 'new', 'missing', 'changed' ), true ) || $serious || empty( $f['perm_ok'] ) ) {
				$n++;
			}
		}
		return $n;
	}

	/**
	 * Aktuellen Stand freigeben.
	 *
	 * @param string $key Datei.
	 * @return bool
	 */
	public static function accept( $key ) {
		$files = self::files();
		if ( ! isset( $files[ $key ] ) ) {
			return false;
		}
		$baseline = (array) get_option( self::OPT_BASELINE, array() );
		if ( isset( $baseline[ $key ] ) ) {
			self::push_history( $key, $baseline[ $key ] );
		}
		$baseline[ $key ] = self::baseline_entry( self::snapshot( $files[ $key ]['path'] ), get_current_user_id(), 'Manuell freigegeben' );
		update_option( self::OPT_BASELINE, $baseline, false );
		Log::add( 'htaccess_accepted', sprintf( '.htaccess (%s) freigegeben', $files[ $key ]['label'] ), array( 'severity' => Log::WARNING ) );
		self::check( false );
		return true;
	}

	/**
	 * Freigegebenen Stand wiederherstellen (mit Rollback bei Fehlern).
	 *
	 * @param string $key Datei.
	 * @return true|\WP_Error
	 */
	public static function restore( $key ) {
		$files    = self::files();
		$baseline = (array) get_option( self::OPT_BASELINE, array() );
		if ( ! isset( $files[ $key ], $baseline[ $key ] ) ) {
			return new \WP_Error( 'fgs_htaccess', 'Keine Referenz vorhanden.' );
		}
		$path    = $files[ $key ]['path'];
		$current = self::snapshot( $path );
		self::push_history( $key, self::baseline_entry( $current, 0, 'Vor Wiederherstellung' ) );

		$result = $baseline[ $key ]['exists']
			? self::write_safely( $path, $baseline[ $key ]['content'], $current )
			: self::delete_safely( $path, $current );

		if ( true === $result ) {
			Log::add( 'htaccess_restored', sprintf( '.htaccess (%s) wiederhergestellt', $files[ $key ]['label'] ), array( 'severity' => Log::WARNING ) );
			self::check( false );
		}
		return $result;
	}

	/**
	 * Schreibt eine Datei und prüft danach per Loopback, ob die Seite noch läuft.
	 * Bei HTTP 5xx wird der vorherige Zustand automatisch zurückgeschrieben.
	 *
	 * @param string $path     Pfad.
	 * @param string $content  Inhalt.
	 * @param array  $previous Vorheriger Snapshot.
	 * @return true|\WP_Error
	 */
	public static function write_safely( $path, $content, array $previous ) {
		$dir = dirname( $path );
		if ( ! is_dir( $dir ) || ( file_exists( $path ) ? ! is_writable( $path ) : ! is_writable( $dir ) ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable
			return new \WP_Error( 'fgs_htaccess', 'Datei ist nicht beschreibbar: ' . $path );
		}
		if ( false === file_put_contents( $path, $content, LOCK_EX ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			return new \WP_Error( 'fgs_htaccess', 'Schreiben fehlgeschlagen: ' . $path );
		}
		if ( false === self::loopback_ok() ) {
			if ( $previous['exists'] ) {
				file_put_contents( $path, $previous['content'], LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			} else {
				wp_delete_file( $path );
			}
			Log::add( 'htaccess_rollback', 'Website lieferte nach .htaccess-Änderung einen Serverfehler – automatisch zurückgerollt', array( 'severity' => Log::CRITICAL ) );
			return new \WP_Error( 'fgs_htaccess_rollback', 'Die Website hat nach der Änderung einen Serverfehler geliefert (z. B. nicht erlaubte Direktive). Die Änderung wurde automatisch zurückgenommen.' );
		}
		return true;
	}

	/**
	 * Datei entfernen (mit Rollback).
	 *
	 * @param string $path     Pfad.
	 * @param array  $previous Snapshot.
	 * @return true|\WP_Error
	 */
	private static function delete_safely( $path, array $previous ) {
		if ( ! $previous['exists'] ) {
			return true;
		}
		wp_delete_file( $path );
		if ( file_exists( $path ) ) {
			return new \WP_Error( 'fgs_htaccess', 'Datei konnte nicht entfernt werden: ' . $path );
		}
		if ( false === self::loopback_ok() ) {
			file_put_contents( $path, $previous['content'], LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			return new \WP_Error( 'fgs_htaccess_rollback', 'Website lieferte danach einen Fehler – zurückgerollt.' );
		}
		return true;
	}

	/**
	 * Loopback-Test der Startseite.
	 *
	 * @return bool|null true = ok, false = Serverfehler, null = nicht prüfbar.
	 */
	public static function loopback_ok() {
		$response = wp_remote_get(
			add_query_arg( 'fgs_lb', wp_generate_password( 8, false ), home_url( '/' ) ),
			array(
				'timeout'     => 15,
				'redirection' => 0,
				'sslverify'   => apply_filters( 'https_local_ssl_verify', false ),
				'headers'     => array( 'Cache-Control' => 'no-cache' ),
			)
		);
		if ( is_wp_error( $response ) ) {
			return null;
		}
		return (int) wp_remote_retrieve_response_code( $response ) < 500;
	}

	/**
	 * Verwalteten Härtungsblock setzen oder entfernen.
	 *
	 * @return array Ergebnis je Datei: key => true|\WP_Error (nur bearbeitete Dateien).
	 */
	public static function apply_hardening() {
		if ( ! function_exists( 'insert_with_markers' ) ) {
			require_once ABSPATH . 'wp-admin/includes/misc.php';
		}
		$results = array();
		$files   = self::files();

		$targets = array(
			'root'    => Settings::get( 'htaccess_hardening' ) ? self::root_rules() : array(),
			'uploads' => Settings::get( 'protect_uploads_php' ) ? self::uploads_rules() : array(),
		);

		foreach ( $targets as $key => $lines ) {
			$path    = $files[ $key ]['path'];
			$before  = self::snapshot( $path );
			$has_blk = $before['exists'] && false !== strpos( $before['content'], '# BEGIN ' . self::MARKER );
			if ( empty( $lines ) && ! $has_blk ) {
				continue; // Nichts zu tun.
			}
			if ( ! is_dir( dirname( $path ) ) ) {
				wp_mkdir_p( dirname( $path ) );
			}
			if ( ! $before['exists'] && ! is_writable( dirname( $path ) ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable
				$results[ $key ] = new \WP_Error( 'fgs_htaccess', 'Verzeichnis nicht beschreibbar: ' . dirname( $path ) );
				continue;
			}
			if ( ! insert_with_markers( $path, self::MARKER, $lines ) ) {
				$results[ $key ] = new \WP_Error( 'fgs_htaccess', 'Schreiben fehlgeschlagen: ' . $path );
				continue;
			}
			if ( false === self::loopback_ok() ) {
				if ( $before['exists'] ) {
					file_put_contents( $path, $before['content'], LOCK_EX ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
				} else {
					wp_delete_file( $path );
				}
				Log::add( 'htaccess_rollback', 'Härtungsregeln verursachten einen Serverfehler – zurückgerollt', array( 'severity' => Log::CRITICAL ) );
				$results[ $key ] = new \WP_Error( 'fgs_htaccess_rollback', 'Der Server akzeptiert die Regeln für ' . $files[ $key ]['label'] . ' nicht (HTTP 5xx). Änderung zurückgenommen.' );
				continue;
			}
			// Eigene Änderung direkt als Referenz übernehmen.
			$baseline = (array) get_option( self::OPT_BASELINE, array() );
			if ( isset( $baseline[ $key ] ) ) {
				self::push_history( $key, $baseline[ $key ] );
			}
			$baseline[ $key ] = self::baseline_entry( self::snapshot( $path ), get_current_user_id(), 'FG-Shield-Härtung' );
			update_option( self::OPT_BASELINE, $baseline, false );
			$results[ $key ] = true;
		}
		self::check( false );
		return $results;
	}

	/**
	 * Härtungsregeln für die Haupt-.htaccess (Apache 2.2/2.4, LiteSpeed).
	 *
	 * @return string[]
	 */
	public static function root_rules() {
		$deny = array(
			'<IfModule mod_authz_core.c>',
			'    Require all denied',
			'</IfModule>',
			'<IfModule !mod_authz_core.c>',
			'    Order allow,deny',
			'    Deny from all',
			'</IfModule>',
		);
		$lines = array(
			'# Verwaltet von FG Shield – Änderungen bitte im Plugin vornehmen.',
			'# Sensible Dateien sperren',
			'<FilesMatch "^(?:wp-config\.php|wp-config-sample\.php|\.htaccess|\.htpasswd|\.user\.ini|php\.ini|readme\.html|license\.txt|debug\.log|error_log|install\.php)$">',
		);
		foreach ( $deny as $d ) {
			$lines[] = '  ' . $d;
		}
		$lines[] = '</FilesMatch>';
		$lines[] = '# Backup-, Dump- und Versionsverwaltungs-Dateien sperren';
		$lines[] = '<FilesMatch "\.(?:sql|sql\.gz|bak|old|orig|swp|swo|log|ini|sh|env|git|svn|dist)$">';
		foreach ( $deny as $d ) {
			$lines[] = '  ' . $d;
		}
		$lines[] = '</FilesMatch>';
		if ( 'disable' === Settings::get( 'xmlrpc_mode' ) ) {
			$lines[] = '# XML-RPC sperren';
			$lines[] = '<Files "xmlrpc.php">';
			foreach ( $deny as $d ) {
				$lines[] = '  ' . $d;
			}
			$lines[] = '</Files>';
		}
		$lines[] = '# Verzeichnislisting abschalten';
		$lines[] = '<IfModule mod_autoindex.c>';
		$lines[] = '  Options -Indexes';
		$lines[] = '</IfModule>';
		$lines[] = '# Versteckte Dateien/Ordner (außer .well-known) sperren';
		$lines[] = '<IfModule mod_rewrite.c>';
		$lines[] = '  RewriteEngine On';
		$lines[] = '  RewriteRule "(^|/)\.(?!well-known/)" - [F,L]';
		$lines[] = '</IfModule>';
		return apply_filters( 'fgs_htaccess_root_rules', $lines );
	}

	/**
	 * Regeln für das Upload-Verzeichnis: keine Skriptausführung.
	 *
	 * @return string[]
	 */
	public static function uploads_rules() {
		return apply_filters(
			'fgs_htaccess_uploads_rules',
			array(
				'# Verwaltet von FG Shield – keine Skriptausführung in Uploads',
				'<FilesMatch "\.(?:php[0-9]?|phtml|pht|phar|phps|cgi|pl|py|sh|shtml)$">',
				'  <IfModule mod_authz_core.c>',
				'    Require all denied',
				'  </IfModule>',
				'  <IfModule !mod_authz_core.c>',
				'    Order allow,deny',
				'    Deny from all',
				'  </IfModule>',
				'</FilesMatch>',
				'<IfModule mod_php.c>',
				'  php_flag engine off',
				'</IfModule>',
				'<IfModule mod_php7.c>',
				'  php_flag engine off',
				'</IfModule>',
			)
		);
	}

	/**
	 * Erkennt typische Malware-/Spam-Muster in .htaccess.
	 *
	 * @param string $content Inhalt.
	 * @return array Liste [line, severity, desc, text].
	 */
	public static function scan( $content ) {
		$rules = array(
			array( '/\bphp_value\s+auto_(?:prepend|append)_file\b/i', 3, 'PHP-Datei wird bei jedem Aufruf eingeschleust (auto_prepend/append)' ),
			array( '/\b(?:AddHandler|AddType|SetHandler)\b.*(?:x-httpd-php|application\/x-httpd|php\d?-script).*$/i', 2, 'PHP-Ausführung für weitere Dateitypen aktiviert' ),
			array( '/\b(?:AddHandler|AddType)\b.*\.(?:jpe?g|png|gif|ico|txt|css|js|svg|webp|pdf)\b/i', 3, 'Bild-/Textdateien werden als Skript ausgeführt' ),
			array( '/RewriteCond\s+%\{HTTP_REFERER\}.*(?:google|bing|yahoo|yandex|baidu|duckduckgo|facebook)/i', 3, 'Weiterleitung abhängig von Suchmaschinen-Referrer (SEO-Spam)' ),
			array( '/RewriteCond\s+%\{HTTP_USER_AGENT\}.*(?:android|iphone|ipad|mobile|blackberry|opera\s+mini|googlebot)/i', 2, 'Weiterleitung abhängig vom User-Agent (Mobile-/Bot-Cloaking)' ),
			array( '/^\s*ErrorDocument\s+\d{3}\s+https?:\/\//im', 3, 'Fehlerseite leitet auf externe Domain um' ),
			array( '/\bphp_(?:value|flag)\s+(?:allow_url_include|allow_url_fopen)\s+(?:1|on)\b/i', 3, 'Remote-Includes aktiviert' ),
			array( '/\bphp_(?:value|flag)\s+(?:disable_functions|open_basedir|safe_mode)\b/i', 2, 'Sicherheitsrelevante PHP-Einstellung verändert' ),
			array( '/\b(?:base64_decode|eval\s*\(|gzinflate|str_rot13)\b/i', 3, 'Verschleierter Code in .htaccess' ),
			array( '/\bOptions\s+.*\+(?:Indexes|ExecCGI)\b/i', 2, 'Verzeichnislisting oder CGI aktiviert' ),
			array( '/\bAllow\s+from\s+all\b.*$|\bRequire\s+all\s+granted\b/im', 1, 'Zugriff ausdrücklich für alle erlaubt (prüfen, ob gewollt)' ),
		);

		$findings = array();
		$lines    = preg_split( '/\r\n|\r|\n/', (string) $content );
		foreach ( $lines as $i => $line ) {
			$trim = ltrim( $line );
			if ( '' === $trim || '#' === $trim[0] ) {
				continue;
			}
			foreach ( $rules as $r ) {
				if ( preg_match( $r[0], $line ) ) {
					$findings[] = array(
						'line'     => $i + 1,
						'severity' => $r[1],
						'desc'     => $r[2],
						'text'     => mb_substr( trim( $line ), 0, 200 ),
					);
				}
			}
			// Externe Weiterleitungen per RewriteRule [R].
			if ( preg_match( '/^\s*RewriteRule\s+\S+\s+(https?:\/\/[^\s\/]+)/i', $line, $m ) ) {
				$host = strtolower( (string) wp_parse_url( $m[1], PHP_URL_HOST ) );
				$own  = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
				$base = preg_replace( '/^www\./', '', $own );
				if ( $host && $host !== $own && $host !== $base && substr( $host, - strlen( '.' . $base ) ) !== '.' . $base && false === strpos( $host, '%{' ) ) {
					$findings[] = array(
						'line'     => $i + 1,
						'severity' => 2,
						'desc'     => 'Weiterleitung auf fremde Domain: ' . $host,
						'text'     => mb_substr( trim( $line ), 0, 200 ),
					);
				}
			}
		}
		return $findings;
	}

	/**
	 * Unterschiedet sich nur der "# BEGIN WordPress"-Block (mit reinen Rewrite-Zeilen)?
	 *
	 * @param string $old Alt.
	 * @param string $new Neu.
	 * @return bool
	 */
	public static function only_wordpress_block_changed( $old, $new ) {
		$pattern = '/# BEGIN WordPress.*?# END WordPress\R?/s';
		if ( ! preg_match( $pattern, $new, $block ) ) {
			return false;
		}
		if ( preg_replace( $pattern, '', $old ) !== preg_replace( $pattern, '', $new ) ) {
			return false;
		}
		// Im neuen Block dürfen nur Standard-Direktiven stehen.
		foreach ( preg_split( '/\R/', $block[0] ) as $line ) {
			$line = trim( $line );
			if ( '' === $line || '#' === $line[0] ) {
				continue;
			}
			if ( ! preg_match( '/^(?:<\/?IfModule[^>]*>|RewriteEngine\s+On|RewriteBase\s+\/\S*|RewriteRule\s+\S+\s+\S+(?:\s+\[[A-Z,=0-9_:%{}]+\])?|RewriteCond\s+%\{(?:REQUEST_FILENAME|HTTP:Authorization)\}\s+\S+(?:\s+\[[A-Z,]+\])?)$/i', $line ) ) {
				return false;
			}
			// Keine externen Ziele.
			if ( preg_match( '/https?:\/\//i', $line ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * Änderungen per E-Mail melden.
	 *
	 * @param array $changed Geänderte Dateien.
	 */
	private static function notify( array $changed ) {
		$to    = apply_filters( 'fgs_alert_email', get_option( 'admin_email' ) );
		$site  = wp_parse_url( home_url(), PHP_URL_HOST );
		$lines = array( 'FG Shield hat Änderungen an .htaccess-Dateien auf ' . $site . ' festgestellt:', '' );
		foreach ( $changed as $f ) {
			$lines[] = sprintf( '• %s (%s): %s', $f['label'], $f['path'], self::state_label( $f['state'] ) );
			foreach ( $f['findings'] as $finding ) {
				$lines[] = sprintf( '    ⚠ Zeile %d: %s', $finding['line'], $finding['desc'] );
			}
		}
		$lines[] = '';
		$lines[] = 'Prüfen, freigeben oder wiederherstellen:';
		$lines[] = admin_url( 'admin.php?page=fg-shield&tab=htaccess' );
		$lines[] = '';
		$lines[] = 'Wenn Sie die Änderung nicht selbst vorgenommen haben (z. B. durch Speichern der Permalinks oder ein Cache-Plugin), behandeln Sie dies als möglichen Einbruch.';
		wp_mail( $to, sprintf( '[%s] Sicherheitswarnung: .htaccess wurde verändert', $site ), implode( "\n", $lines ) );
	}

	/**
	 * Lesbarer Zustand.
	 *
	 * @param string $state Zustand.
	 * @return string
	 */
	public static function state_label( $state ) {
		$labels = array(
			'ok'      => 'unverändert',
			'absent'  => 'nicht vorhanden',
			'new'     => 'neu angelegt',
			'missing' => 'gelöscht',
			'changed' => 'verändert',
		);
		return isset( $labels[ $state ] ) ? $labels[ $state ] : $state;
	}

	/**
	 * Referenz-Datensatz.
	 *
	 * @param array  $snap    Snapshot.
	 * @param int    $user_id Benutzer.
	 * @param string $note    Notiz.
	 * @return array
	 */
	private static function baseline_entry( array $snap, $user_id, $note ) {
		return array(
			'exists'  => $snap['exists'],
			'hash'    => $snap['hash'],
			'content' => $snap['content'],
			'time'    => time(),
			'user_id' => (int) $user_id,
			'note'    => $note,
		);
	}

	/**
	 * Verlauf (letzte 10 Stände je Datei).
	 *
	 * @param string $key   Datei.
	 * @param array  $entry Eintrag.
	 */
	private static function push_history( $key, array $entry ) {
		$history = (array) get_option( self::OPT_HISTORY, array() );
		$list    = isset( $history[ $key ] ) ? (array) $history[ $key ] : array();
		array_unshift( $list, $entry );
		$history[ $key ] = array_slice( $list, 0, 10 );
		update_option( self::OPT_HISTORY, $history, false );
	}

	/**
	 * Referenzinhalt einer Datei.
	 *
	 * @param string $key Datei.
	 * @return array|null
	 */
	public static function baseline( $key ) {
		$baseline = (array) get_option( self::OPT_BASELINE, array() );
		return isset( $baseline[ $key ] ) ? $baseline[ $key ] : null;
	}
}
