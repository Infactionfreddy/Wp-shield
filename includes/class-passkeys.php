<?php
/**
 * Passkeys (WebAuthn): Registrierung, zweiter Faktor und passwortlose Anmeldung
 * auf wp-login.php sowie im WooCommerce-Konto.
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Passkeys.
 */
class Passkeys {

	const META_HANDLE = 'fgs_webauthn_handle';

	/**
	 * Instanz.
	 *
	 * @var Passkeys|null
	 */
	private static $instance = null;

	/**
	 * Singleton.
	 *
	 * @return Passkeys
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
		add_filter( 'authenticate', array( $this, 'block_password' ), 40, 3 );
		add_action( 'application_password_did_authenticate', array( $this, 'merke_anwendungspasswort' ) );
		if ( ! Settings::get( 'tfa_allow_passkey' ) ) {
			return;
		}
		// Profil (angemeldet).
		add_action( 'wp_ajax_fgs_pk_reg_options', array( $this, 'ajax_reg_options' ) );
		add_action( 'wp_ajax_fgs_pk_reg_verify', array( $this, 'ajax_reg_verify' ) );
		add_action( 'wp_ajax_fgs_pk_delete', array( $this, 'ajax_delete' ) );
		add_action( 'wp_ajax_fgs_pk_rename', array( $this, 'ajax_rename' ) );

		// Passwortlose Anmeldung.
		if ( Settings::get( 'passkey_passwordless' ) ) {
			add_action( 'wp_ajax_nopriv_fgs_pk_login_options', array( $this, 'ajax_login_options' ) );
			add_action( 'wp_ajax_nopriv_fgs_pk_login_verify', array( $this, 'ajax_login_verify' ) );
			add_action( 'login_form', array( $this, 'login_button' ) );
			add_action( 'woocommerce_login_form_end', array( $this, 'login_button' ) );
			add_action( 'login_enqueue_scripts', array( $this, 'enqueue_login' ) );
			add_action( 'wp_enqueue_scripts', array( $this, 'enqueue_front' ) );
		}
	}

	/* ---------------------------------------------------------------------
	 * Konfiguration
	 * ------------------------------------------------------------------- */

	/**
	 * Relying-Party-ID (Domain ohne Port).
	 *
	 * @return string
	 */
	public static function rp_id() {
		return (string) apply_filters( 'fgs_webauthn_rp_id', strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) );
	}

	/**
	 * Erlaubte Origins.
	 *
	 * @return string[]
	 */
	public static function origins() {
		$origins = array();
		foreach ( array( home_url(), site_url(), admin_url() ) as $url ) {
			$p = wp_parse_url( $url );
			if ( empty( $p['host'] ) ) {
				continue;
			}
			$origin    = ( isset( $p['scheme'] ) ? $p['scheme'] : 'https' ) . '://' . strtolower( $p['host'] ) . ( isset( $p['port'] ) ? ':' . $p['port'] : '' );
			$origins[] = $origin;
		}
		return array_values( array_unique( apply_filters( 'fgs_webauthn_origins', $origins ) ) );
	}

	/**
	 * UV verlangen?
	 *
	 * @return bool
	 */
	private static function require_uv() {
		return 'required' === Settings::get( 'passkey_user_verification' );
	}

	/**
	 * Zufälliger, nicht personenbezogener User-Handle.
	 *
	 * @param int $user_id Benutzer.
	 * @return string base64url
	 */
	public static function user_handle( $user_id ) {
		$handle = (string) get_user_meta( $user_id, self::META_HANDLE, true );
		if ( '' === $handle ) {
			$handle = Crypto::b64u_encode( random_bytes( 32 ) );
			update_user_meta( $user_id, self::META_HANDLE, $handle );
		}
		return $handle;
	}

	/* ---------------------------------------------------------------------
	 * Datenbank
	 * ------------------------------------------------------------------- */

	/**
	 * Tabelle.
	 *
	 * @return string
	 */
	private static function table() {
		global $wpdb;
		return $wpdb->prefix . 'fgs_passkeys';
	}

	/**
	 * Anzahl Passkeys.
	 *
	 * @param int $user_id Benutzer.
	 * @return int
	 */
	public static function count_for_user( $user_id ) {
		global $wpdb;
		$table = self::table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE user_id = %d", $user_id ) );
	}

	/**
	 * Passkeys eines Benutzers.
	 *
	 * @param int $user_id Benutzer.
	 * @return array
	 */
	public static function list_for_user( $user_id ) {
		global $wpdb;
		$table = self::table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT id, credential_id, name, transports, aaguid, backup_eligible, created, last_used, alg FROM {$table} WHERE user_id = %d ORDER BY created ASC", $user_id ), ARRAY_A );
	}

	/**
	 * Credential über ID finden.
	 *
	 * @param string $raw_id Binäre Credential-ID.
	 * @return array|null
	 */
	public static function find( $raw_id ) {
		global $wpdb;
		$table = self::table();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE credential_hash = %s", hash( 'sha256', $raw_id ) ), ARRAY_A );
		return $row ? $row : null;
	}

	/** Benutzer-Meta: Anmeldung nur mit Passkey (vom Konto selbst eingeschaltet). */
	const META_ONLY = 'fgs_passkey_only';
	/**
	 * Mindestzahl Passkeys, damit „nur Passkey“ eingeschaltet werden darf (Schutz vor Aussperren).
	 *
	 * @return int
	 */
	public static function only_min() {
		return max( 1, (int) apply_filters( 'fgs_passkey_only_min', 2 ) );
	}
	/**
	 * Gilt für dieses Konto „nur Passkey“? Fällt automatisch aus, wenn kein Passkey mehr da ist,
	 * die passwortlose Anmeldung abgeschaltet wurde oder FGS_DISABLE_PASSKEY_ONLY gesetzt ist.
	 *
	 * @param int $user_id Benutzer.
	 * @return bool
	 */
	public static function only_active( $user_id ) {
		if ( defined( 'FGS_DISABLE_PASSKEY_ONLY' ) && FGS_DISABLE_PASSKEY_ONLY ) {
			return false;
		}
		if ( ! Settings::get( 'passkey_passwordless' ) || ! Settings::get( 'tfa_allow_passkey' ) ) {
			return false;
		}
		return (bool) get_user_meta( $user_id, self::META_ONLY, true ) && self::count_for_user( $user_id ) > 0;
	}
	/**
	 * Passwort-Anmeldung für „nur Passkey“-Konten abweisen. Erst nach richtigem Passwort, damit die
	 * Fehlermeldung nichts über fremde Konten verrät. Anwendungspasswörter (REST/XML-RPC) bleiben erlaubt.
	 *
	 * @param mixed  $user     Ergebnis.
	 * @param string $username Benutzer.
	 * @param string $password Passwort.
	 * @return mixed
	 */
	/** @var array Konten, die in dieser Anfrage mit Anwendungspasswort angemeldet wurden (nicht anfragenweit, sondern je Konto: XML-RPC-Multicall). */
	public static $app_pw_users = array();
	/**
	 * Anwendungspasswort erfolgreich geprüft: genau dieses Konto vormerken.
	 *
	 * @param \WP_User $user Konto.
	 */
	public function merke_anwendungspasswort( $user ) {
		if ( $user instanceof \WP_User ) {
			self::$app_pw_users[ $user->ID ] = true;
		}
	}
	public function block_password( $user, $username, $password ) {
		if ( ! $user instanceof \WP_User || isset( self::$app_pw_users[ $user->ID ] ) ) {
			return $user;
		}
		if ( self::only_active( $user->ID ) ) {
			return new \WP_Error( 'fgs_passkey_only', '<strong>Hinweis:</strong> Dieses Konto meldet sich nur mit Passkey an. Bitte „Mit Passkey anmelden“ verwenden.' );
		}
		return $user;
	}
	/**
	 * Alle Passkeys eines Benutzers löschen.
	 *
	 * @param int $user_id Benutzer.
	 */
	public static function delete_all_for_user( $user_id ) {
		global $wpdb;
		$wpdb->delete( self::table(), array( 'user_id' => (int) $user_id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		delete_user_meta( $user_id, self::META_HANDLE );
		delete_user_meta( $user_id, self::META_ONLY );
	}

	/* ---------------------------------------------------------------------
	 * Optionen
	 * ------------------------------------------------------------------- */

	/**
	 * Optionen für navigator.credentials.create().
	 *
	 * @param \WP_User $user Benutzer.
	 * @return array
	 */
	public function registration_options( $user ) {
		$challenge = Crypto::b64u_encode( random_bytes( 32 ) );
		set_transient( 'fgs_pk_reg_' . $user->ID, $challenge, 5 * MINUTE_IN_SECONDS );

		$exclude = array();
		foreach ( self::list_for_user( $user->ID ) as $pk ) {
			$exclude[] = array(
				'type'       => 'public-key',
				'id'         => $pk['credential_id'],
				'transports' => array_filter( explode( ',', (string) $pk['transports'] ) ),
			);
		}

		return array(
			'challenge'              => $challenge,
			'rp'                     => array(
				'id'   => self::rp_id(),
				'name' => wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ),
			),
			'user'                   => array(
				'id'          => self::user_handle( $user->ID ),
				'name'        => $user->user_email ? $user->user_email : $user->user_login,
				'displayName' => $user->display_name,
			),
			'pubKeyCredParams'       => array(
				array( 'type' => 'public-key', 'alg' => Webauthn::ALG_ES256 ),
				array( 'type' => 'public-key', 'alg' => Webauthn::ALG_EDDSA ),
				array( 'type' => 'public-key', 'alg' => Webauthn::ALG_RS256 ),
			),
			'timeout'                => 120000,
			'attestation'            => 'none',
			'authenticatorSelection' => array(
				'residentKey'        => Settings::get( 'passkey_passwordless' ) ? 'required' : 'preferred',
				'requireResidentKey' => (bool) Settings::get( 'passkey_passwordless' ),
				'userVerification'   => self::require_uv() ? 'required' : 'preferred',
			),
			'excludeCredentials'     => $exclude,
		);
	}

	/**
	 * Optionen für navigator.credentials.get().
	 *
	 * @param int|null $user_id Benutzer (null = passwortlos/discoverable).
	 * @return array
	 */
	public function assertion_options( $user_id = null ) {
		$allow = array();
		if ( $user_id ) {
			foreach ( self::list_for_user( $user_id ) as $pk ) {
				$allow[] = array(
					'type'       => 'public-key',
					'id'         => $pk['credential_id'],
					'transports' => array_values( array_filter( explode( ',', (string) $pk['transports'] ) ) ),
				);
			}
		}
		return array(
			'challenge'        => Crypto::b64u_encode( random_bytes( 32 ) ),
			'rpId'             => self::rp_id(),
			'timeout'          => 120000,
			'userVerification' => self::require_uv() ? 'required' : 'preferred',
			'allowCredentials' => $allow,
		);
	}

	/* ---------------------------------------------------------------------
	 * Verifikation
	 * ------------------------------------------------------------------- */

	/**
	 * Registrierung prüfen und speichern.
	 *
	 * @param int    $user_id   Benutzer.
	 * @param string $json      PublicKeyCredential als JSON.
	 * @param string $challenge Erwartete Challenge.
	 * @param string $name      Anzeigename.
	 * @return int|\WP_Error Datensatz-ID.
	 */
	public function verify_registration( $user_id, $json, $challenge, $name = '' ) {
		try {
			$cred = json_decode( (string) $json, true );
			if ( ! is_array( $cred ) || ( $cred['type'] ?? '' ) !== 'public-key' || empty( $cred['response']['clientDataJSON'] ) || empty( $cred['response']['attestationObject'] ) ) {
				throw new \UnexpectedValueException( 'Ungültige Antwort des Authenticators' );
			}
			$client_raw = Crypto::b64u_decode( $cred['response']['clientDataJSON'] );
			$check      = Webauthn::check_client_data( $client_raw, 'webauthn.create', $challenge, self::origins() );
			if ( true !== $check ) {
				throw new \UnexpectedValueException( $check );
			}

			$att = Cbor::decode_all( (string) Crypto::b64u_decode( $cred['response']['attestationObject'] ) );
			if ( ! is_array( $att ) || ! isset( $att['authData'], $att['fmt'] ) ) {
				throw new \UnexpectedValueException( 'attestationObject ungültig' );
			}
			$auth  = Webauthn::parse_auth_data( $att['authData'] );
			$check = Webauthn::check_auth_data( $auth, self::rp_id(), self::require_uv() );
			if ( true !== $check ) {
				throw new \UnexpectedValueException( $check );
			}
			if ( ! ( $auth['flags'] & Webauthn::FLAG_AT ) || '' === $auth['cred_id'] ) {
				throw new \UnexpectedValueException( 'Keine Schlüsseldaten enthalten' );
			}
			$raw_id = Crypto::b64u_decode( (string) ( $cred['rawId'] ?? $cred['id'] ?? '' ) );
			if ( ! is_string( $raw_id ) || ! hash_equals( $auth['cred_id'], $raw_id ) ) {
				throw new \UnexpectedValueException( 'Credential-ID stimmt nicht überein' );
			}
			if ( self::find( $raw_id ) ) {
				throw new \UnexpectedValueException( 'Dieser Passkey ist bereits registriert' );
			}
			list( $key, $alg ) = Webauthn::cose_to_key( $auth['cose'] );
		} catch ( \Throwable $e ) {
			Log::add( 'passkey_failed', 'Registrierung: ' . $e->getMessage(), array( 'severity' => Log::WARNING, 'user_id' => $user_id ) );
			return new \WP_Error( 'fgs_passkey', $e->getMessage() );
		}

		$transports = array();
		if ( ! empty( $cred['response']['transports'] ) && is_array( $cred['response']['transports'] ) ) {
			foreach ( $cred['response']['transports'] as $t ) {
				if ( in_array( $t, array( 'usb', 'nfc', 'ble', 'internal', 'hybrid', 'smart-card' ), true ) ) {
					$transports[] = $t;
				}
			}
		}

		global $wpdb;
		$name = '' !== trim( (string) $name ) ? mb_substr( sanitize_text_field( $name ), 0, 100 ) : 'Passkey ' . wp_date( 'd.m.Y' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$ok = $wpdb->insert(
			self::table(),
			array(
				'user_id'         => (int) $user_id,
				'credential_hash' => hash( 'sha256', $raw_id ),
				'credential_id'   => Crypto::b64u_encode( $raw_id ),
				'public_key'      => $key,
				'alg'             => (int) $alg,
				'sign_count'      => (int) $auth['sign_count'],
				'name'            => $name,
				'transports'      => implode( ',', $transports ),
				'aaguid'          => Webauthn::uuid( $auth['aaguid'] ),
				'backup_eligible' => ( $auth['flags'] & Webauthn::FLAG_BE ) ? 1 : 0,
				'created'         => time(),
			)
		);
		if ( ! $ok ) {
			return new \WP_Error( 'fgs_passkey', 'Passkey konnte nicht gespeichert werden.' );
		}
		Log::add( 'passkey_added', 'Passkey hinzugefügt: ' . $name, array( 'user_id' => $user_id ) );
		return (int) $wpdb->insert_id;
	}

	/**
	 * Assertion prüfen.
	 *
	 * @param string   $json      PublicKeyCredential als JSON.
	 * @param string   $challenge Erwartete Challenge.
	 * @param int|null $user_id   Erwarteter Benutzer (null = beliebig, passwortlos).
	 * @return int|\WP_Error Benutzer-ID.
	 */
	public function verify_assertion( $json, $challenge, $user_id = null ) {
		$row = null;
		try {
			$cred = json_decode( (string) $json, true );
			if ( ! is_array( $cred ) || ( $cred['type'] ?? '' ) !== 'public-key' || empty( $cred['response']['clientDataJSON'] ) || empty( $cred['response']['authenticatorData'] ) || empty( $cred['response']['signature'] ) ) {
				throw new \UnexpectedValueException( 'Ungültige Antwort des Authenticators' );
			}
			$raw_id = Crypto::b64u_decode( (string) ( $cred['rawId'] ?? $cred['id'] ?? '' ) );
			$row    = is_string( $raw_id ) && '' !== $raw_id ? self::find( $raw_id ) : null;
			if ( ! $row ) {
				throw new \UnexpectedValueException( 'Unbekannter Passkey' );
			}
			if ( null !== $user_id && (int) $row['user_id'] !== (int) $user_id ) {
				throw new \UnexpectedValueException( 'Passkey gehört zu einem anderen Konto' );
			}

			$client_raw = (string) Crypto::b64u_decode( $cred['response']['clientDataJSON'] );
			$check      = Webauthn::check_client_data( $client_raw, 'webauthn.get', $challenge, self::origins() );
			if ( true !== $check ) {
				throw new \UnexpectedValueException( $check );
			}
			// Challenge atomar verbrauchen (verhindert doppelte Einlösung durch parallele Anfragen).
			if ( ! Blocklist::claim( 'chal:' . $challenge, 15 * MINUTE_IN_SECONDS ) ) {
				throw new \UnexpectedValueException( 'Challenge wurde bereits verwendet' );
			}

			$auth_raw = (string) Crypto::b64u_decode( $cred['response']['authenticatorData'] );
			$auth     = Webauthn::parse_auth_data( $auth_raw );
			$check    = Webauthn::check_auth_data( $auth, self::rp_id(), self::require_uv() );
			if ( true !== $check ) {
				throw new \UnexpectedValueException( $check );
			}

			$sig = (string) Crypto::b64u_decode( $cred['response']['signature'] );
			if ( ! Webauthn::verify_signature( $row['public_key'], (int) $row['alg'], $auth_raw . hash( 'sha256', $client_raw, true ), $sig ) ) {
				throw new \UnexpectedValueException( 'Signatur ungültig' );
			}

			if ( ! empty( $cred['response']['userHandle'] ) ) {
				$handle = (string) get_user_meta( (int) $row['user_id'], self::META_HANDLE, true );
				if ( '' === $handle || ! hash_equals( $handle, Crypto::b64u_encode( (string) Crypto::b64u_decode( $cred['response']['userHandle'] ) ) ) ) {
					throw new \UnexpectedValueException( 'User-Handle stimmt nicht' );
				}
			}

			// Klon-Erkennung über den Signaturzähler.
			$stored = (int) $row['sign_count'];
			$new    = (int) $auth['sign_count'];
			if ( ( $stored > 0 || $new > 0 ) && $new <= $stored ) {
				throw new \UnexpectedValueException( 'Signaturzähler ungültig – möglicherweise geklonter Authenticator' );
			}
		} catch ( \Throwable $e ) {
			Log::add(
				'passkey_failed',
				$e->getMessage(),
				array(
					'severity' => Log::WARNING,
					'user_id'  => $row ? (int) $row['user_id'] : 0,
				)
			);
			return new \WP_Error( 'fgs_passkey', $e->getMessage() );
		}

		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery
		$wpdb->update(
			self::table(),
			array(
				'sign_count' => $new,
				'last_used'  => time(),
			),
			array( 'id' => (int) $row['id'] )
		);
		return (int) $row['user_id'];
	}

	/* ---------------------------------------------------------------------
	 * AJAX – Profil
	 * ------------------------------------------------------------------- */

	/**
	 * Registrierungsoptionen.
	 */
	public function ajax_reg_options() {
		$user = Profile::guard( true, true );
		wp_send_json_success( $this->registration_options( $user ) );
	}

	/**
	 * Registrierung abschließen.
	 */
	public function ajax_reg_verify() {
		$user      = Profile::guard( true, false );
		$challenge = (string) get_transient( 'fgs_pk_reg_' . $user->ID );
		delete_transient( 'fgs_pk_reg_' . $user->ID );
		$json   = isset( $_POST['credential'] ) ? (string) wp_unslash( $_POST['credential'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.NonceVerification.Missing
		$name   = isset( $_POST['name'] ) ? sanitize_text_field( wp_unslash( $_POST['name'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$result = $this->verify_registration( $user->ID, $json, $challenge, $name );
		if ( is_wp_error( $result ) ) {
			wp_send_json_error( array( 'message' => $result->get_error_message() ), 400 );
		}
		delete_user_meta( $user->ID, Two_Factor::META_GRACE );
		wp_send_json_success( array( 'html' => Profile::instance()->passkey_rows( $user->ID ) ) );
	}

	/**
	 * Passkey löschen.
	 */
	public function ajax_delete() {
		$user = Profile::guard( false, true );
		$id   = isset( $_POST['id'] ) ? (int) $_POST['id'] : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( self::only_active( $user->ID ) && self::count_for_user( $user->ID ) - 1 < self::only_min() ) {
			wp_send_json_error( array( 'message' => sprintf( 'Bei aktivem „Nur mit Passkey“ müssen mindestens %d Passkeys bleiben. Bitte zuerst „Passwort-Anmeldung wieder erlauben“ wählen.', self::only_min() ) ), 400 );
		}
		global $wpdb;
		$deleted = $wpdb->delete( self::table(), array( 'id' => $id, 'user_id' => $user->ID ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		if ( $deleted ) {
			Log::add( 'passkey_removed', 'Passkey entfernt', array( 'severity' => Log::WARNING, 'user_id' => $user->ID, 'data' => array( 'by' => get_current_user_id() ) ) );
		}
		wp_send_json_success( array( 'html' => Profile::instance()->passkey_rows( $user->ID ) ) );
	}

	/**
	 * Passkey umbenennen.
	 */
	public function ajax_rename() {
		$user = Profile::guard( false, false );
		$id   = isset( $_POST['id'] ) ? (int) $_POST['id'] : 0; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$name = isset( $_POST['name'] ) ? mb_substr( sanitize_text_field( wp_unslash( $_POST['name'] ) ), 0, 100 ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( '' !== $name ) {
			global $wpdb;
			$wpdb->update( self::table(), array( 'name' => $name ), array( 'id' => $id, 'user_id' => $user->ID ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		}
		wp_send_json_success( array( 'html' => Profile::instance()->passkey_rows( $user->ID ) ) );
	}

	/* ---------------------------------------------------------------------
	 * AJAX – passwortlose Anmeldung
	 * ------------------------------------------------------------------- */

	/**
	 * Challenge für passwortlose Anmeldung.
	 */
	public function ajax_login_options() {
		if ( Login_Guard::instance()->is_locked() ) {
			wp_send_json_error( array( 'message' => 'Zu viele fehlgeschlagene Versuche. Bitte später erneut versuchen.' ), 429 );
		}
		if ( Blocklist::increment( 'pkopt:' . IP::get(), 600 ) > 60 ) {
			wp_send_json_error( array( 'message' => 'Zu viele Anfragen.' ), 429 );
		}
		$options = $this->assertion_options( null );
		$id      = bin2hex( random_bytes( 16 ) );
		set_transient( 'fgs_pk_pl_' . $id, $options['challenge'], 5 * MINUTE_IN_SECONDS );
		wp_send_json_success(
			array(
				'id'      => $id,
				'options' => $options,
			)
		);
	}

	/**
	 * Passwortlose Anmeldung prüfen.
	 */
	public function ajax_login_verify() {
		if ( Login_Guard::instance()->is_locked() ) {
			wp_send_json_error( array( 'message' => 'Zu viele fehlgeschlagene Versuche. Bitte später erneut versuchen.' ), 429 );
		}
		// phpcs:disable WordPress.Security.NonceVerification.Missing
		$id        = isset( $_POST['id'] ) ? preg_replace( '/[^a-f0-9]/', '', (string) wp_unslash( $_POST['id'] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$challenge = 32 === strlen( $id ) ? (string) get_transient( 'fgs_pk_pl_' . $id ) : '';
		if ( '' !== $challenge ) {
			delete_transient( 'fgs_pk_pl_' . $id );
		}
		$json     = isset( $_POST['credential'] ) ? (string) wp_unslash( $_POST['credential'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$redirect = isset( $_POST['redirect_to'] ) ? wp_validate_redirect( (string) wp_unslash( $_POST['redirect_to'] ), '' ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$remember = ! empty( $_POST['remember'] );
		// phpcs:enable

		$result = $this->verify_assertion( $json, $challenge, null );
		if ( is_wp_error( $result ) ) {
			Login_Guard::instance()->register_failure( '', 'passkey' );
			wp_send_json_error( array( 'message' => 'Anmeldung mit Passkey fehlgeschlagen. Bitte erneut versuchen oder mit Passwort anmelden.' ), 403 );
		}
		$user = get_userdata( $result );
		if ( ! $user ) {
			wp_send_json_error( array( 'message' => 'Konto nicht gefunden.' ), 403 );
		}
		Log::add( 'passkey_login', 'Passwortlose Anmeldung per Passkey', array( 'user_id' => $user->ID, 'username' => $user->user_login ) );
		$url = Two_Factor::instance()->complete_login( $user, $remember, $redirect, 'passkey', false, true );
		wp_send_json_success( array( 'redirect' => $url ) );
	}

	/* ---------------------------------------------------------------------
	 * Frontend
	 * ------------------------------------------------------------------- */

	/**
	 * Button „Mit Passkey anmelden“.
	 */
	public function login_button() {
		if ( is_user_logged_in() ) {
			return;
		}
		echo '<div class="fgs-passkey-login-wrap"><p class="fgs-or"><span>oder</span></p>'
			. '<button type="button" class="button button-large fgs-passkey-login" data-fgs-passkey-login>'
			. '<svg aria-hidden="true" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"/><path d="M10.85 12.15 19 4"/><path d="m18 5 2 2"/><path d="m15 8 2 2"/></svg>'
			. ' Mit Passkey anmelden</button><p class="fgs-passkey-status" aria-live="polite"></p></div>';
	}

	/**
	 * Skript-Konfiguration.
	 *
	 * @return array
	 */
	private function script_config() {
		return array(
			'ajax'      => admin_url( 'admin-ajax.php' ),
			'supported' => 'Ihr Browser unterstützt keine Passkeys.',
			'cancelled' => 'Vorgang abgebrochen.',
			'working'   => 'Bitte bestätigen Sie mit Ihrem Gerät …',
		);
	}

	/**
	 * Login-Seite.
	 */
	public function enqueue_login() {
		wp_enqueue_style( 'fgs-login', FGS_URL . 'assets/css/login.css', array(), FGS_VERSION );
		wp_enqueue_script( 'fgs-passkeys', FGS_URL . 'assets/js/passkeys.js', array(), FGS_VERSION, true );
		wp_localize_script( 'fgs-passkeys', 'FGS_PK', $this->script_config() );
	}

	/**
	 * WooCommerce „Mein Konto“ / Checkout.
	 */
	public function enqueue_front() {
		if ( is_user_logged_in() ) {
			return;
		}
		$is_wc = ( function_exists( 'is_account_page' ) && is_account_page() ) || ( function_exists( 'is_checkout' ) && is_checkout() );
		if ( ! apply_filters( 'fgs_enqueue_front_passkeys', $is_wc ) ) {
			return;
		}
		$this->enqueue_login();
	}
}
