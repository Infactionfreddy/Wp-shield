<?php
/**
 * Update-Service über GitHub Releases mit Ed25519-signierten Paketen.
 *
 * Ablauf:
 * - Plugin-Header „Update URI: https://github.com/…“ → WordPress fragt über den Filter
 *   update_plugins_github.com nach Updates (nicht bei wordpress.org, kein Slug-Kapern möglich).
 * - Neueste Version kommt aus der GitHub-API (gecacht, 6 h).
 * - Vor der Installation wird das ZIP heruntergeladen und gegen die Ed25519-Signatur
 *   (Release-Asset *.zip.sig) mit den im Plugin hinterlegten öffentlichen Schlüsseln geprüft.
 *   Unsignierte oder manipulierte Pakete werden verworfen.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Updater.
 */
class Updater {

	const REPO      = 'Infactionfreddy/wp-firewall';
	const CACHE_KEY = 'fgs_update_release';
	const CACHE_TTL = 6 * HOUR_IN_SECONDS;

	/**
	 * Vertrauenswürdige öffentliche Signaturschlüssel (Base64, Ed25519).
	 * Mehrere Einträge erlauben eine Schlüsselrotation.
	 */
	const PUBLIC_KEYS = array(
		'kPsxPb0WprzrEBF+HUHWbGMVyAK8XoKn0GcNocLoAVk=',
	);

	/**
	 * Instanz.
	 *
	 * @var Updater|null
	 */
	private static $instance = null;

	/**
	 * Singleton.
	 *
	 * @return Updater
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
		if ( defined( 'FGS_DISABLE_UPDATES' ) && FGS_DISABLE_UPDATES ) {
			return;
		}
		add_filter( 'update_plugins_github.com', array( $this, 'check_update' ), 10, 4 );
		add_filter( 'plugins_api', array( $this, 'plugin_info' ), 20, 3 );
		add_filter( 'upgrader_pre_download', array( $this, 'verified_download' ), 10, 4 );
		add_action( 'upgrader_process_complete', array( $this, 'flush_cache' ), 10, 0 );
	}

	/**
	 * Plugin-Basisname.
	 *
	 * @return string
	 */
	private function basename() {
		return plugin_basename( FGS_FILE );
	}

	/**
	 * Neuestes Release (gecacht).
	 *
	 * @param bool $force Cache ignorieren.
	 * @return array|null version, zip, sig, url, body, published, requires_php, requires, tested
	 */
	public function latest( $force = false ) {
		$cached = get_site_transient( self::CACHE_KEY );
		if ( ! $force && is_array( $cached ) ) {
			return empty( $cached['version'] ) ? null : $cached;
		}

		$response = wp_remote_get(
			'https://api.github.com/repos/' . self::REPO . '/releases/latest',
			array(
				'timeout' => 10,
				'headers' => array(
					'Accept'               => 'application/vnd.github+json',
					'X-GitHub-Api-Version' => '2022-11-28',
					'User-Agent'           => 'WP-Firewall/' . FGS_VERSION . '; ' . home_url(),
				),
			)
		);

		$release = null;
		if ( ! is_wp_error( $response ) && 200 === (int) wp_remote_retrieve_response_code( $response ) ) {
			$release = $this->parse_release( json_decode( wp_remote_retrieve_body( $response ), true ) );
		}

		// Auch Fehlschläge kurz cachen (Rate-Limit der GitHub-API schonen).
		set_site_transient( self::CACHE_KEY, $release ? $release : array( 'version' => '' ), $release ? self::CACHE_TTL : HOUR_IN_SECONDS );
		return $release;
	}

	/**
	 * GitHub-Release auswerten.
	 *
	 * @param mixed $json API-Antwort.
	 * @return array|null
	 */
	public function parse_release( $json ) {
		if ( ! is_array( $json ) || ! empty( $json['draft'] ) || ! empty( $json['prerelease'] ) || empty( $json['tag_name'] ) ) {
			return null;
		}
		$version = ltrim( (string) $json['tag_name'], 'vV' );
		if ( ! preg_match( '/^\d+\.\d+\.\d+$/', $version ) ) {
			return null;
		}
		$zip = '';
		$sig = '';
		foreach ( isset( $json['assets'] ) ? (array) $json['assets'] : array() as $asset ) {
			$name = isset( $asset['name'] ) ? (string) $asset['name'] : '';
			$url  = isset( $asset['browser_download_url'] ) ? (string) $asset['browser_download_url'] : '';
			if ( ! self::is_own_download( $url ) ) {
				continue; // Nur Assets genau dieses Repos.
			}
			if ( 'wp-firewall-' . $version . '.zip' === $name ) {
				$zip = $url;
			} elseif ( 'wp-firewall-' . $version . '.zip.sig' === $name ) {
				$sig = $url;
			}
		}
		if ( '' === $zip || '' === $sig ) {
			return null; // Ohne Signatur kein Update.
		}

		$body = isset( $json['body'] ) ? (string) $json['body'] : '';
		$meta = array(
			'requires_php' => '7.4',
			'requires'     => '6.2',
			'tested'       => '',
		);
		foreach ( array( 'requires_php' => 'Requires PHP', 'requires' => 'Requires at least', 'tested' => 'Tested up to' ) as $key => $label ) {
			if ( preg_match( '/^' . preg_quote( $label, '/' ) . ':\s*([0-9.]+)/mi', $body, $m ) ) {
				$meta[ $key ] = $m[1];
			}
		}

		return array_merge(
			$meta,
			array(
				'version'   => $version,
				'zip'       => $zip,
				'sig'       => $sig,
				'url'       => isset( $json['html_url'] ) ? esc_url_raw( $json['html_url'] ) : 'https://github.com/' . self::REPO,
				'body'      => $body,
				'published' => isset( $json['published_at'] ) ? (string) $json['published_at'] : '',
			)
		);
	}

	/**
	 * Filter update_plugins_github.com.
	 *
	 * @param array|false $update      Bisheriges Ergebnis.
	 * @param array       $plugin_data Header-Daten.
	 * @param string      $plugin_file Plugin-Datei.
	 * @param array       $locales     Sprachen.
	 * @return array|false
	 */
	public function check_update( $update, $plugin_data, $plugin_file, $locales ) {
		if ( $plugin_file !== $this->basename() ) {
			return $update;
		}
		$release = $this->latest();
		if ( ! $release ) {
			return $update;
		}
		return array(
			'id'           => 'https://github.com/' . self::REPO,
			'slug'         => dirname( $this->basename() ),
			'version'      => $release['version'],
			'url'          => $release['url'],
			'package'      => $release['zip'],
			'requires'     => $release['requires'],
			'tested'       => $release['tested'],
			'requires_php' => $release['requires_php'],
			'icons'        => array(),
		);
	}

	/**
	 * „Details ansehen“-Dialog.
	 *
	 * @param mixed  $result Ergebnis.
	 * @param string $action Aktion.
	 * @param object $args   Argumente.
	 * @return mixed
	 */
	public function plugin_info( $result, $action, $args ) {
		if ( 'plugin_information' !== $action || empty( $args->slug ) || dirname( $this->basename() ) !== $args->slug ) {
			return $result;
		}
		$release = $this->latest();
		if ( ! $release ) {
			return $result;
		}
		return (object) array(
			'name'          => 'WP Firewall & Anmeldeschutz',
			'slug'          => $args->slug,
			'version'       => $release['version'],
			'author'        => 'infactionfreddy',
			'homepage'      => 'https://github.com/' . self::REPO,
			'requires'      => $release['requires'],
			'tested'        => $release['tested'],
			'requires_php'  => $release['requires_php'],
			'last_updated'  => $release['published'],
			'download_link' => $release['zip'],
			'sections'      => array(
				'description' => '<p>Firewall, Brute-Force-Schutz, Zwei-Faktor-Anmeldung, Passkeys, .htaccess-Kontrolle und Audit-Log.</p><p>Pakete werden vor der Installation per Ed25519-Signatur geprüft.</p>',
				'changelog'   => $this->markdown( $release['body'] ),
			),
		);
	}

	/**
	 * Sehr einfache Markdown-Darstellung der Release-Notes (sicher escaped).
	 *
	 * @param string $md Markdown.
	 * @return string
	 */
	private function markdown( $md ) {
		$out  = '';
		$list = false;
		foreach ( preg_split( '/\R/', (string) $md ) as $line ) {
			$line = rtrim( $line );
			if ( preg_match( '/^\s*[-*]\s+(.*)$/', $line, $m ) ) {
				if ( ! $list ) {
					$out .= '<ul>';
					$list = true;
				}
				$out .= '<li>' . esc_html( $m[1] ) . '</li>';
				continue;
			}
			if ( $list ) {
				$out .= '</ul>';
				$list = false;
			}
			if ( preg_match( '/^#{1,6}\s+(.*)$/', $line, $m ) ) {
				$out .= '<h4>' . esc_html( $m[1] ) . '</h4>';
			} elseif ( '' !== trim( $line ) ) {
				$out .= '<p>' . esc_html( $line ) . '</p>';
			}
		}
		return $list ? $out . '</ul>' : $out;
	}

	/**
	 * Paket selbst herunterladen und Signatur prüfen, bevor WordPress es entpackt.
	 *
	 * @param bool|string|\WP_Error $reply      Bisheriges Ergebnis.
	 * @param string                $package    Paket-URL.
	 * @param \WP_Upgrader          $upgrader   Upgrader.
	 * @param array                 $hook_extra Zusatzdaten.
	 * @return bool|string|\WP_Error
	 */
	public function verified_download( $reply, $package, $upgrader = null, $hook_extra = array() ) {
		if ( false !== $reply ) {
			return $reply;
		}
		$is_ours = ( isset( $hook_extra['plugin'] ) && $hook_extra['plugin'] === $this->basename() )
			|| self::is_own_download( (string) $package );
		if ( ! $is_ours ) {
			return $reply;
		}
		if ( ! self::is_own_download( (string) $package ) ) {
			return new \WP_Error( 'fgs_update_source', 'WP Firewall: Update-Quelle nicht vertrauenswürdig – abgebrochen.' );
		}

		if ( ! function_exists( 'download_url' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		if ( $upgrader instanceof \WP_Upgrader ) {
			$upgrader->skin->feedback( 'WP Firewall: Paket wird heruntergeladen und Signatur geprüft …' );
		}

		$file = download_url( $package, 300 );
		if ( is_wp_error( $file ) ) {
			return $file;
		}

		$sig_response = wp_remote_get( $package . '.sig', array( 'timeout' => 30 ) );
		$signature    = is_wp_error( $sig_response ) ? '' : trim( (string) wp_remote_retrieve_body( $sig_response ) );

		if ( ! self::verify_file( $file, $signature ) ) {
			wp_delete_file( $file );
			Log::add( 'update_rejected', 'Update-Paket mit ungültiger oder fehlender Signatur verworfen', array( 'severity' => Log::CRITICAL, 'data' => array( 'package' => $package ) ) );
			return new \WP_Error( 'fgs_update_signature', 'WP Firewall: Die Signatur des Update-Pakets ist ungültig. Das Update wurde aus Sicherheitsgründen abgebrochen.' );
		}

		Log::add( 'update_verified', 'Signiertes Update-Paket verifiziert', array( 'data' => array( 'package' => basename( $package ) ) ) );
		return $file;
	}

	/**
	 * Stammt die URL aus den Releases dieses Repos? (GitHub-Namen sind nicht case-sensitiv.)
	 *
	 * @param string $url URL.
	 * @return bool
	 */
	public static function is_own_download( $url ) {
		$prefix = 'https://github.com/' . self::REPO . '/releases/download/';
		return 0 === strncasecmp( (string) $url, $prefix, strlen( $prefix ) ) && false === strpos( substr( (string) $url, strlen( $prefix ) ), '..' );
	}

	/**
	 * Ed25519-Signatur einer Datei prüfen.
	 *
	 * @param string $file      Pfad.
	 * @param string $signature Base64-Signatur.
	 * @return bool
	 */
	public static function verify_file( $file, $signature ) {
		if ( ! function_exists( 'sodium_crypto_sign_verify_detached' ) || ! is_readable( $file ) ) {
			return false;
		}
		$sig = base64_decode( (string) $signature, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
		if ( false === $sig || SODIUM_CRYPTO_SIGN_BYTES !== strlen( $sig ) ) {
			return false;
		}
		$data = (string) file_get_contents( $file ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		foreach ( apply_filters( 'fgs_update_public_keys', self::PUBLIC_KEYS ) as $key ) {
			$pub = base64_decode( (string) $key, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
			if ( false !== $pub && SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES === strlen( $pub ) && sodium_crypto_sign_verify_detached( $sig, $data, $pub ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Cache leeren (nach Updates oder manuell).
	 */
	public function flush_cache() {
		delete_site_transient( self::CACHE_KEY );
	}
}
