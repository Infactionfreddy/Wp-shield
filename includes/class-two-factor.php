<?php
/**
 * Zwei-Faktor-Anmeldung: TOTP, E-Mail-OTP, Backup-Codes, Passkey als zweiter Faktor,
 * vertrauenswürdige Geräte und Pflicht-Einrichtung für privilegierte Rollen.
 *
 * Ablauf: Nach korrektem Passwort (wp_login) wird die gerade erzeugte Sitzung sofort
 * verworfen und ein kurzlebiger, signierter Zwischenschritt gestartet. Erst nach
 * bestandenem zweiten Faktor wird das Login-Cookie gesetzt. Funktioniert für wp-login.php
 * und alle Formulare, die wp_signon() nutzen (z. B. WooCommerce „Mein Konto“, Checkout).
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Two_Factor.
 */
class Two_Factor {

	const PENDING_COOKIE = 'fgs_pending';
	const TRUST_COOKIE   = 'fgs_trust';
	const PENDING_TTL    = 600;
	const MAX_ATTEMPTS   = 5;
	const MAX_USER_FAILS = 10;   // Fehlversuche pro Konto und Stunde (IP-unabhängig).
	const USER_LOCK      = 3600; // Sperre der Code-Methoden in Sekunden.
	const GRACE_DAYS     = 3;

	const META_TOTP      = 'fgs_totp_secret';
	const META_TOTP_LAST = 'fgs_totp_last';
	const META_EMAIL     = 'fgs_email_otp';
	const META_BACKUP    = 'fgs_backup_codes';
	const META_TRUSTED   = 'fgs_trusted_devices';
	const META_GRACE     = 'fgs_tfa_grace_until';

	/**
	 * Instanz.
	 *
	 * @var Two_Factor|null
	 */
	private static $instance = null;

	/**
	 * Wird gerade ein Login abgefangen?
	 *
	 * @var bool
	 */
	private $intercepting = false;

	/**
	 * Abfangen umgehen (nach bestandener 2FA).
	 *
	 * @var bool
	 */
	private $bypass = false;

	/**
	 * Zuletzt erzeugtes Session-Token.
	 *
	 * @var string|null
	 */
	private $last_token = null;

	/**
	 * Singleton.
	 *
	 * @return Two_Factor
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
		if ( ! Settings::get( 'tfa_enabled' ) ) {
			return;
		}
		add_action( 'set_logged_in_cookie', array( $this, 'capture_token' ), 10, 6 );
		add_action( 'set_auth_cookie', array( $this, 'capture_token' ), 10, 6 );
		add_action( 'wp_set_password', array( $this, 'password_changed' ), 10, 2 );
		add_action( 'profile_update', array( $this, 'profile_password_changed' ), 10, 2 );
		add_action( 'after_password_reset', array( $this, 'password_reset_done' ), 10, 1 );
		add_action( 'wp_login', array( $this, 'intercept' ), 0, 2 );
		add_filter( 'authenticate', array( $this, 'block_api_password' ), 30, 3 );
		add_action( 'login_form_fgs_2fa', array( $this, 'login_page' ) );
		add_action( 'login_form_fgs_2fa_cancel', array( $this, 'cancel' ) );
		add_action( 'admin_init', array( $this, 'enforce_setup' ), 1 );
		add_action( 'admin_notices', array( $this, 'setup_notice' ) );
		add_filter( 'wp_login_errors', array( $this, 'login_messages' ) );
	}

	/**
	 * Meldungen auf wp-login.php nach Abbruch/Ablauf.
	 *
	 * @param \WP_Error $errors Fehler.
	 * @return \WP_Error
	 */
	public function login_messages( $errors ) {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended
		if ( isset( $_GET['fgs_expired'] ) ) {
			$errors->add( 'fgs_expired', 'Die Zwei-Faktor-Bestätigung ist abgelaufen. Bitte melden Sie sich erneut an.', 'message' );
		}
		if ( isset( $_GET['fgs_2fa_failed'] ) ) {
			$errors->add( 'fgs_2fa_failed', '<strong>Fehler:</strong> Zu viele ungültige Codes. Bitte melden Sie sich erneut an.' );
		}
		// phpcs:enable
		return $errors;
	}

	/**
	 * Läuft gerade eine Abfang-Aktion?
	 *
	 * @return bool
	 */
	public function is_intercepting() {
		return $this->intercepting;
	}

	/**
	 * Session-Token mitschneiden, um es beim Abfangen zu verwerfen.
	 *
	 * @param string $cookie     Cookie.
	 * @param int    $expire     Ablauf.
	 * @param int    $expiration Ablauf.
	 * @param int    $user_id    Benutzer.
	 * @param string $scheme     Schema.
	 * @param string $token      Session-Token.
	 */
	public function capture_token( $cookie, $expire, $expiration, $user_id, $scheme, $token = '' ) {
		if ( '' !== (string) $token ) {
			$this->last_token = $token;
		}
	}

	/**
	 * Passwort geändert/zurückgesetzt: vertrauenswürdige Geräte widerrufen.
	 *
	 * @param string $password Neues Passwort.
	 * @param int    $user_id  Benutzer.
	 */
	public function password_changed( $password, $user_id ) {
		self::revoke_trusted( (int) $user_id );
	}

	/**
	 * Passwortänderung über Profil/REST/wp_update_user (läuft über wp_insert_user, nicht wp_set_password).
	 *
	 * @param int      $user_id  Benutzer.
	 * @param \WP_User $old_user Daten vor der Änderung.
	 */
	public function profile_password_changed( $user_id, $old_user ) {
		$new = get_userdata( $user_id );
		if ( $new && $old_user instanceof \WP_User && ! hash_equals( (string) $old_user->user_pass, (string) $new->user_pass ) ) {
			self::revoke_trusted( (int) $user_id );
		}
	}

	/**
	 * Passwort über „Passwort vergessen“ zurückgesetzt.
	 *
	 * @param \WP_User $user Benutzer.
	 */
	public function password_reset_done( $user ) {
		if ( $user instanceof \WP_User ) {
			self::revoke_trusted( $user->ID );
		}
	}

	/**
	 * Sind die Code-Methoden (TOTP, E-Mail, Backup) für das Konto gesperrt?
	 *
	 * @param int $user_id Benutzer.
	 * @return bool
	 */
	public static function codes_locked( $user_id ) {
		return Blocklist::count( 'tfalock:' . (int) $user_id ) > 0;
	}

	/**
	 * Fehlversuch pro Konto zählen; bei Überschreitung Code-Methoden sperren und Inhaber informieren.
	 * Schützt vor verteiltem Durchprobieren von Codes über viele IPs (Angreifer kennt das Passwort).
	 *
	 * @param \WP_User $user Benutzer.
	 */
	private function register_user_failure( $user ) {
		$fails = Blocklist::increment( 'tfafail:' . $user->ID, HOUR_IN_SECONDS );
		if ( $fails < self::MAX_USER_FAILS || self::codes_locked( $user->ID ) ) {
			return;
		}
		Blocklist::increment( 'tfalock:' . $user->ID, self::USER_LOCK );
		Log::add(
			'tfa_locked',
			sprintf( 'Code-Eingabe für %s nach %d Fehlversuchen gesperrt (Passwort ist vermutlich bekannt)', $user->user_login, $fails ),
			array( 'severity' => Log::CRITICAL, 'user_id' => $user->ID, 'username' => $user->user_login )
		);
		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		wp_mail(
			$user->user_email,
			sprintf( '[%s] Sicherheitswarnung: Ihr Passwort wird vermutlich missbraucht', $site ),
			sprintf(
				"Hallo %s,\n\nbei Ihrem Konto auf %s wurde das richtige Passwort eingegeben, danach aber %d-mal ein falscher Bestätigungscode.\nDas deutet darauf hin, dass Dritte Ihr Passwort kennen. Die Code-Eingabe ist für eine Stunde gesperrt; die Anmeldung mit Passkey funktioniert weiterhin.\n\nBitte ändern Sie umgehend Ihr Passwort: %s\n",
				$user->display_name,
				$site,
				$fails,
				wp_lostpassword_url()
			)
		);
		do_action( 'fgs_2fa_account_locked', $user );
	}

	/* ---------------------------------------------------------------------
	 * Status je Benutzer
	 * ------------------------------------------------------------------- */

	/**
	 * Hat der Benutzer TOTP?
	 *
	 * @param int $user_id Benutzer.
	 * @return bool
	 */
	public static function has_totp( $user_id ) {
		return Settings::get( 'tfa_allow_totp' ) && '' !== (string) get_user_meta( $user_id, self::META_TOTP, true );
	}

	/**
	 * E-Mail-OTP aktiv?
	 *
	 * @param int $user_id Benutzer.
	 * @return bool
	 */
	public static function has_email( $user_id ) {
		return Settings::get( 'tfa_allow_email' ) && (bool) get_user_meta( $user_id, self::META_EMAIL, true );
	}

	/**
	 * Passkeys vorhanden?
	 *
	 * @param int $user_id Benutzer.
	 * @return bool
	 */
	public static function has_passkey( $user_id ) {
		return Settings::get( 'tfa_allow_passkey' ) && Passkeys::count_for_user( $user_id ) > 0;
	}

	/**
	 * Verbleibende Backup-Codes.
	 *
	 * @param int $user_id Benutzer.
	 * @return int
	 */
	public static function backup_count( $user_id ) {
		$codes = get_user_meta( $user_id, self::META_BACKUP, true );
		return is_array( $codes ) ? count( $codes ) : 0;
	}

	/**
	 * Ist mindestens ein zweiter Faktor eingerichtet?
	 *
	 * @param int $user_id Benutzer.
	 * @return bool
	 */
	public static function user_has_2fa( $user_id ) {
		return self::has_totp( $user_id ) || self::has_email( $user_id ) || self::has_passkey( $user_id );
	}

	/**
	 * Ist 2FA für die Rolle Pflicht?
	 *
	 * @param \WP_User $user Benutzer.
	 * @return bool
	 */
	public static function is_required( $user ) {
		if ( ! $user instanceof \WP_User ) {
			return false;
		}
		$required = (array) Settings::get( 'tfa_required_roles', array() );
		return (bool) apply_filters( 'fgs_2fa_required', (bool) array_intersect( (array) $user->roles, $required ), $user );
	}

	/* ---------------------------------------------------------------------
	 * Login abfangen
	 * ------------------------------------------------------------------- */

	/**
	 * Nach erfolgreichem Passwort: Sitzung verwerfen, 2FA-Schritt starten.
	 *
	 * @param string   $login Login.
	 * @param \WP_User $user  Benutzer.
	 */
	public function intercept( $login, $user ) {
		if ( $this->bypass || ! $user instanceof \WP_User ) {
			return;
		}
		if ( ! self::user_has_2fa( $user->ID ) ) {
			return;
		}
		if ( $this->trusted_device_valid( $user->ID ) ) {
			Log::add( 'tfa_success', '2FA übersprungen: vertrauenswürdiges Gerät', array( 'user_id' => $user->ID, 'username' => $login ) );
			return;
		}

		$this->intercepting = true;

		// Gerade erzeugte Sitzung vernichten und Cookies löschen. Das bereits gesendete
		// Login-Cookie ist damit serverseitig wertlos, auch wenn ein Client es auswertet.
		if ( class_exists( 'WP_Session_Tokens' ) ) {
			$sessions = \WP_Session_Tokens::get_instance( $user->ID );
			if ( $this->last_token ) {
				$sessions->destroy( $this->last_token );
			} else {
				// Fallback: Token unbekannt (z. B. durch fremdes Plugin verändert) → alle Sitzungen beenden.
				$sessions->destroy_all();
				Log::add( 'tfa_challenge', 'Sitzungs-Token nicht ermittelbar – alle Sitzungen beendet', array( 'severity' => Log::WARNING, 'user_id' => $user->ID ) );
			}
		}
		wp_clear_auth_cookie();
		wp_set_current_user( 0 );

		// phpcs:disable WordPress.Security.NonceVerification
		$remember = ! empty( $_POST['rememberme'] );
		$redirect = '';
		if ( ! empty( $_REQUEST['redirect_to'] ) ) {
			$redirect = (string) wp_unslash( $_REQUEST['redirect_to'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		} elseif ( ! empty( $_POST['redirect'] ) ) { // WooCommerce.
			$redirect = (string) wp_unslash( $_POST['redirect'] ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		} elseif ( false === strpos( isset( $_SERVER['SCRIPT_NAME'] ) ? sanitize_text_field( wp_unslash( $_SERVER['SCRIPT_NAME'] ) ) : '', 'wp-login.php' ) ) {
			$redirect = (string) wp_get_referer();
		}
		// phpcs:enable

		$this->create_pending( $user, $remember, $redirect );
		Log::add( 'tfa_challenge', 'Zweiter Faktor angefordert', array( 'user_id' => $user->ID, 'username' => $login ) );

		$url = $this->challenge_url();
		if ( wp_doing_ajax() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ) {
			wp_send_json_error(
				array(
					'message'  => 'Zwei-Faktor-Bestätigung erforderlich.',
					'redirect' => $url,
					'fgs_2fa'  => true,
				),
				401
			);
		}
		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * URL des 2FA-Schritts.
	 *
	 * @return string
	 */
	public function challenge_url() {
		return add_query_arg( 'action', 'fgs_2fa', wp_login_url() );
	}

	/**
	 * Passwort-Logins über XML-RPC/REST für 2FA-Konten sperren (Application Passwords bleiben erlaubt).
	 *
	 * @param mixed  $user     Ergebnis.
	 * @param string $username Benutzer.
	 * @param string $password Passwort.
	 * @return mixed
	 */
	public function block_api_password( $user, $username, $password ) {
		if ( ! $user instanceof \WP_User ) {
			return $user;
		}
		$api = ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST );
		if ( ! $api || did_action( 'application_password_did_authenticate' ) ) {
			return $user;
		}
		if ( self::user_has_2fa( $user->ID ) ) {
			return new \WP_Error( 'fgs_2fa_api', 'Dieses Konto nutzt Zwei-Faktor-Anmeldung. Bitte ein Anwendungspasswort verwenden.' );
		}
		return $user;
	}

	/* ---------------------------------------------------------------------
	 * Zwischenschritt (Pending Login)
	 * ------------------------------------------------------------------- */

	/**
	 * Pending-Login anlegen.
	 *
	 * @param \WP_User $user     Benutzer.
	 * @param bool     $remember Angemeldet bleiben.
	 * @param string   $redirect Ziel.
	 * @return string Token.
	 */
	private function create_pending( $user, $remember, $redirect ) {
		$token = bin2hex( random_bytes( 32 ) );
		$data  = array(
			'user_id'    => (int) $user->ID,
			'remember'   => (bool) $remember,
			'redirect'   => wp_validate_redirect( $redirect, '' ),
			'created'    => time(),
			'attempts'   => 0,
			'ua'         => $this->ua_hash(),
			'email_hash' => '',
			'email_exp'  => 0,
			'email_sent' => 0,
			'email_last' => 0,
			'challenge'  => '',
		);
		set_transient( $this->pending_key( $token ), $data, self::PENDING_TTL );
		$this->set_cookie( self::PENDING_COOKIE, $token, time() + self::PENDING_TTL );
		return $token;
	}

	/**
	 * Pending-Login laden.
	 *
	 * @return array|null [token, data]
	 */
	public function load_pending() {
		$token = isset( $_COOKIE[ self::PENDING_COOKIE ] ) ? preg_replace( '/[^a-f0-9]/', '', (string) wp_unslash( $_COOKIE[ self::PENDING_COOKIE ] ) ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- per Regex auf Hex reduziert.
		if ( 64 !== strlen( $token ) ) {
			return null;
		}
		$data = get_transient( $this->pending_key( $token ) );
		if ( ! is_array( $data ) || time() - (int) $data['created'] > self::PENDING_TTL || ! hash_equals( $data['ua'], $this->ua_hash() ) ) {
			return null;
		}
		return array( $token, $data );
	}

	/**
	 * Pending-Login speichern.
	 *
	 * @param string $token Token.
	 * @param array  $data  Daten.
	 */
	public function save_pending( $token, array $data ) {
		$ttl = max( 1, self::PENDING_TTL - ( time() - (int) $data['created'] ) );
		set_transient( $this->pending_key( $token ), $data, $ttl );
	}

	/**
	 * Pending-Login löschen.
	 *
	 * @param string $token Token.
	 */
	private function destroy_pending( $token ) {
		delete_transient( $this->pending_key( $token ) );
		$this->set_cookie( self::PENDING_COOKIE, '', time() - YEAR_IN_SECONDS );
	}

	/**
	 * Transient-Schlüssel.
	 *
	 * @param string $token Token.
	 * @return string
	 */
	private function pending_key( $token ) {
		return 'fgs_pl_' . substr( hash( 'sha256', $token ), 0, 40 );
	}

	/**
	 * User-Agent-Bindung.
	 *
	 * @return string
	 */
	private function ua_hash() {
		$ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? (string) wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		return hash_hmac( 'sha256', $ua, wp_salt( 'nonce' ) );
	}

	/**
	 * Cookie setzen (HttpOnly, Secure, SameSite=Lax).
	 *
	 * @param string $name    Name.
	 * @param string $value   Wert.
	 * @param int    $expires Ablauf.
	 */
	private function set_cookie( $name, $value, $expires ) {
		if ( headers_sent() ) {
			return;
		}
		$paths = array_unique( array( COOKIEPATH, SITECOOKIEPATH ) );
		foreach ( $paths as $path ) {
			setcookie(
				$name,
				$value,
				array(
					'expires'  => $expires,
					'path'     => $path ? $path : '/',
					'domain'   => COOKIE_DOMAIN ? COOKIE_DOMAIN : '',
					'secure'   => is_ssl(),
					'httponly' => true,
					'samesite' => 'Lax',
				)
			);
		}
		if ( '' === $value ) {
			unset( $_COOKIE[ $name ] );
		} else {
			$_COOKIE[ $name ] = $value;
		}
	}

	/**
	 * Abbrechen.
	 */
	public function cancel() {
		$pending = $this->load_pending();
		if ( $pending ) {
			$this->destroy_pending( $pending[0] );
		}
		wp_safe_redirect( wp_login_url() );
		exit;
	}

	/**
	 * 2FA-Seite auf wp-login.php (Anzeige + Verarbeitung).
	 */
	public function login_page() {
		$pending = $this->load_pending();
		if ( ! $pending ) {
			wp_safe_redirect( add_query_arg( 'fgs_expired', '1', wp_login_url() ) );
			exit;
		}
		list( $token, $data ) = $pending;
		$user                 = get_userdata( $data['user_id'] );
		if ( ! $user ) {
			$this->destroy_pending( $token );
			wp_safe_redirect( wp_login_url() );
			exit;
		}

		$error   = null;
		$message = '';

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- eigene, an das Pending-Token gebundene HMAC-Nonce (form_nonce), geprüft mit hash_equals().
		if ( 'post' === ( isset( $_SERVER['REQUEST_METHOD'] ) ? sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : '' ) ) {
			$nonce = isset( $_POST['_fgs_nonce'] ) ? sanitize_text_field( wp_unslash( $_POST['_fgs_nonce'] ) ) : '';
			if ( ! hash_equals( $this->form_nonce( $token ), $nonce ) ) {
				$error = new \WP_Error( 'fgs_nonce', 'Sitzung abgelaufen. Bitte erneut versuchen.' );
			} else {
				$do = isset( $_POST['fgs_do'] ) ? sanitize_key( wp_unslash( $_POST['fgs_do'] ) ) : 'verify';

				if ( 'email' === $do ) {
					$result = $this->send_email_code( $token, $data, $user );
					if ( is_wp_error( $result ) ) {
						$error = $result;
					} else {
						$message = sprintf( 'Ein Code wurde an %s gesendet. Er ist 10 Minuten gültig.', esc_html( $this->mask_email( $user->user_email ) ) );
					}
				} else {
					$method = '';
					$ok     = false;
					if ( 'passkey' === $do ) {
						$json   = isset( $_POST['fgs_passkey_response'] ) ? (string) wp_unslash( $_POST['fgs_passkey_response'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
						$result = Passkeys::instance()->verify_assertion( $json, (string) $data['challenge'], (int) $user->ID );
						$ok     = ! is_wp_error( $result );
						$method = 'passkey';
						// Challenge ist verbraucht.
						$data['challenge'] = '';
					} elseif ( self::codes_locked( $user->ID ) ) {
						$this->save_pending( $token, $data );
						$this->render( $token, $data, $user, new \WP_Error( 'fgs_tfa_locked', 'Die Code-Eingabe ist für dieses Konto wegen zu vieler Fehlversuche vorübergehend gesperrt. Bitte mit Passkey bestätigen oder später erneut versuchen.' ), '' );
						exit;
					} else {
						$code = isset( $_POST['fgs_code'] ) ? sanitize_text_field( wp_unslash( $_POST['fgs_code'] ) ) : '';
						$ok   = $this->verify_code( $user->ID, $code, $data, $method );
					}

					if ( $ok ) {
						$trust = ! empty( $_POST['fgs_trust'] ) && (int) Settings::get( 'tfa_remember_days' ) > 0;
						$this->destroy_pending( $token );
						$this->complete_login( $user, $data['remember'], $data['redirect'], $method, $trust );
					}

					$data['attempts']++;
					Log::add( 'tfa_failed', sprintf( 'Falscher zweiter Faktor (Versuch %d/%d)', $data['attempts'], self::MAX_ATTEMPTS ), array( 'severity' => Log::WARNING, 'user_id' => $user->ID, 'username' => $user->user_login ) );
					Login_Guard::instance()->register_failure( $user->user_login, '2fa' );
					if ( 'passkey' !== $method ) {
						$this->register_user_failure( $user );
					}

					if ( $data['attempts'] >= self::MAX_ATTEMPTS || Login_Guard::instance()->is_locked() ) {
						$this->destroy_pending( $token );
						wp_safe_redirect( add_query_arg( 'fgs_2fa_failed', '1', wp_login_url() ) );
						exit;
					}
					$error = new \WP_Error( 'fgs_invalid', 'passkey' === $method ? 'Passkey konnte nicht bestätigt werden.' : 'Der Code ist ungültig oder abgelaufen.' );
				}
			}
			$this->save_pending( $token, $data );
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing

		$this->render( $token, $data, $user, $error, $message );
		exit;
	}

	/**
	 * Formular-Nonce (an das Pending-Token gebunden).
	 *
	 * @param string $token Token.
	 * @return string
	 */
	private function form_nonce( $token ) {
		return substr( hash_hmac( 'sha256', 'fgs-2fa-form|' . $token, wp_salt( 'nonce' ) ), 0, 32 );
	}

	/**
	 * Formular rendern.
	 *
	 * @param string         $token   Token.
	 * @param array          $data    Daten.
	 * @param \WP_User       $user    Benutzer.
	 * @param \WP_Error|null $error   Fehler.
	 * @param string         $message Info.
	 */
	private function render( $token, array $data, $user, $error, $message ) {
		$has_totp    = self::has_totp( $user->ID );
		$has_email   = self::has_email( $user->ID );
		$has_passkey = self::has_passkey( $user->ID );
		$has_backup  = self::backup_count( $user->ID ) > 0;
		$remember    = (int) Settings::get( 'tfa_remember_days' );

		$pk_options = '';
		if ( $has_passkey ) {
			$opts              = Passkeys::instance()->assertion_options( $user->ID );
			$data['challenge'] = $opts['challenge'];
			$this->save_pending( $token, $data );
			$pk_options = wp_json_encode( $opts );
			Passkeys::instance()->enqueue_login();
		}
		wp_enqueue_style( 'fgs-login', FGS_URL . 'assets/css/login.css', array(), FGS_VERSION );

		$labels = array();
		if ( $has_totp ) {
			$labels[] = 'Authenticator-App';
		}
		if ( $has_email ) {
			$labels[] = 'E-Mail';
		}
		if ( $has_backup ) {
			$labels[] = 'Backup-Code';
		}

		if ( ! function_exists( 'login_header' ) ) {
			wp_die( 'Ungültiger Aufruf.' );
		}
		login_header( 'Zwei-Faktor-Bestätigung', $message ? '<p class="message">' . $message . '</p>' : '', $error );
		$action = esc_url( site_url( 'wp-login.php?action=fgs_2fa', 'login_post' ) );
		$nonce  = $this->form_nonce( $token );
		?>
		<div class="fgs-2fa">
			<p class="fgs-2fa-user">Anmeldung als <strong><?php echo esc_html( $user->display_name ); ?></strong> bestätigen.</p>

			<?php if ( $has_passkey ) : ?>
				<form method="post" action="<?php echo $action; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>" id="fgs-passkey-form" class="fgs-card">
					<input type="hidden" name="_fgs_nonce" value="<?php echo esc_attr( $nonce ); ?>">
					<input type="hidden" name="fgs_do" value="passkey">
					<input type="hidden" name="fgs_passkey_response" value="">
					<?php if ( $remember ) : ?>
						<input type="hidden" name="fgs_trust" value="">
					<?php endif; ?>
					<button type="button" class="button button-primary button-large fgs-btn-passkey" data-fgs-passkey-2fa="<?php echo esc_attr( $pk_options ); ?>">Mit Passkey bestätigen</button>
					<p class="fgs-hint fgs-passkey-status" aria-live="polite"></p>
				</form>
				<?php if ( $has_totp || $has_email || $has_backup ) : ?>
					<p class="fgs-or"><span>oder</span></p>
				<?php endif; ?>
			<?php endif; ?>

			<?php if ( $has_totp || $has_email || $has_backup ) : ?>
				<form method="post" action="<?php echo $action; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>" id="loginform" class="fgs-card">
					<input type="hidden" name="_fgs_nonce" value="<?php echo esc_attr( $nonce ); ?>">
					<input type="hidden" name="fgs_do" value="verify">
					<p>
						<label for="fgs_code">Code (<?php echo esc_html( implode( ', ', $labels ) ); ?>)</label>
						<input type="text" name="fgs_code" id="fgs_code" class="input" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" maxlength="12" required <?php echo $has_passkey ? '' : 'autofocus'; ?>>
					</p>
					<?php if ( $remember ) : ?>
						<p class="forgetmenot"><label><input type="checkbox" name="fgs_trust" value="1"> Diesem Gerät <?php echo (int) $remember; ?> Tage vertrauen</label></p>
					<?php endif; ?>
					<p class="submit"><button type="submit" class="button button-primary button-large">Bestätigen</button></p>
				</form>
			<?php endif; ?>

			<?php if ( $has_email ) : ?>
				<form method="post" action="<?php echo $action; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?>" class="fgs-email-form">
					<input type="hidden" name="_fgs_nonce" value="<?php echo esc_attr( $nonce ); ?>">
					<input type="hidden" name="fgs_do" value="email">
					<button type="submit" class="button-link">Code per E-Mail an <?php echo esc_html( $this->mask_email( $user->user_email ) ); ?> senden</button>
				</form>
			<?php endif; ?>
		</div>
		<p id="nav"><a href="<?php echo esc_url( site_url( 'wp-login.php?action=fgs_2fa_cancel', 'login' ) ); ?>">Abbrechen und zurück zur Anmeldung</a></p>
		<?php
		login_footer( 'fgs_code' );
	}

	/**
	 * Code prüfen (TOTP, E-Mail-OTP oder Backup-Code).
	 *
	 * @param int    $user_id Benutzer.
	 * @param string $code    Code.
	 * @param array  $data    Pending-Daten (by reference für E-Mail-Verbrauch).
	 * @param string $method  Ausgabe: Methode.
	 * @return bool
	 */
	public function verify_code( $user_id, $code, array &$data, &$method ) {
		$code = strtoupper( trim( (string) $code ) );

		// Backup-Code: XXXX-XXXX.
		if ( preg_match( '/^[A-Z0-9]{4}-?[A-Z0-9]{4}$/', $code ) && ! ctype_digit( str_replace( '-', '', $code ) ) ) {
			if ( $this->consume_backup_code( $user_id, $code ) ) {
				$method = 'backup';
				return true;
			}
			return false;
		}

		$digits = preg_replace( '/\D/', '', $code );
		if ( 6 !== strlen( $digits ) ) {
			return false;
		}

		if ( self::has_totp( $user_id ) ) {
			$secret = Crypto::decrypt( get_user_meta( $user_id, self::META_TOTP, true ) );
			if ( $secret ) {
				$step = Totp::verify( $secret, $digits, (int) get_user_meta( $user_id, self::META_TOTP_LAST, true ) );
				// Atomar: derselbe Zeitschritt kann auch bei parallelen Anfragen nur einmal gelten.
				if ( false !== $step && Blocklist::claim( 'totp:' . $user_id . ':' . $step, 5 * MINUTE_IN_SECONDS ) ) {
					update_user_meta( $user_id, self::META_TOTP_LAST, $step );
					$method = 'totp';
					return true;
				}
			}
		}

		if ( self::has_email( $user_id ) && ! empty( $data['email_hash'] ) && time() <= (int) $data['email_exp'] ) {
			$hash = hash_hmac( 'sha256', $digits, wp_salt( 'auth' ) . $data['created'] );
			if ( hash_equals( $data['email_hash'], $hash ) && Blocklist::claim( 'eotp:' . $data['email_hash'], 15 * MINUTE_IN_SECONDS ) ) {
				$data['email_hash'] = '';
				$method             = 'email';
				return true;
			}
		}
		return false;
	}

	/**
	 * E-Mail-Code senden.
	 *
	 * @param string   $token Token.
	 * @param array    $data  Daten.
	 * @param \WP_User $user  Benutzer.
	 * @return true|\WP_Error
	 */
	private function send_email_code( $token, array &$data, $user ) {
		if ( ! self::has_email( $user->ID ) ) {
			return new \WP_Error( 'fgs_email', 'E-Mail-Codes sind für dieses Konto nicht aktiviert.' );
		}
		if ( $data['email_sent'] >= 3 ) {
			return new \WP_Error( 'fgs_email', 'Maximale Anzahl an E-Mail-Codes erreicht. Bitte neu anmelden.' );
		}
		if ( time() - (int) $data['email_last'] < 30 ) {
			return new \WP_Error( 'fgs_email', 'Bitte warten Sie 30 Sekunden, bevor Sie einen neuen Code anfordern.' );
		}
		$code               = str_pad( (string) random_int( 0, 999999 ), 6, '0', STR_PAD_LEFT );
		$data['email_hash'] = hash_hmac( 'sha256', $code, wp_salt( 'auth' ) . $data['created'] );
		$data['email_exp']  = time() + 600;
		$data['email_sent']++;
		$data['email_last'] = time();

		$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$body = sprintf(
			"Hallo %s,\n\nIhr Anmeldecode für %s lautet:\n\n    %s\n\nDer Code ist 10 Minuten gültig.\nAnmeldeversuch von IP %s am %s.\n\nWenn Sie sich nicht gerade anmelden, ändern Sie bitte umgehend Ihr Passwort.",
			$user->display_name,
			$site,
			substr( $code, 0, 3 ) . ' ' . substr( $code, 3 ),
			IP::get(),
			wp_date( 'd.m.Y H:i' )
		);
		$sent = wp_mail( $user->user_email, sprintf( '[%s] Ihr Anmeldecode: %s', $site, $code ), $body );
		$this->save_pending( $token, $data );
		return $sent ? true : new \WP_Error( 'fgs_email', 'Die E-Mail konnte nicht gesendet werden. Bitte eine andere Methode verwenden.' );
	}

	/**
	 * E-Mail maskieren.
	 *
	 * @param string $email E-Mail.
	 * @return string
	 */
	private function mask_email( $email ) {
		$parts = explode( '@', (string) $email );
		if ( 2 !== count( $parts ) ) {
			return '***';
		}
		return mb_substr( $parts[0], 0, 2 ) . str_repeat( '•', max( 2, mb_strlen( $parts[0] ) - 2 ) ) . '@' . $parts[1];
	}

	/**
	 * Login abschließen.
	 *
	 * @param \WP_User $user     Benutzer.
	 * @param bool     $remember Angemeldet bleiben.
	 * @param string   $redirect Ziel.
	 * @param string   $method   Methode.
	 * @param bool     $trust    Gerät vertrauen.
	 * @param bool     $return   URL zurückgeben statt weiterleiten.
	 * @return string|void
	 */
	public function complete_login( $user, $remember, $redirect, $method, $trust = false, $return = false ) {
		$this->bypass = true;
		wp_set_auth_cookie( $user->ID, (bool) $remember );
		wp_set_current_user( $user->ID );
		if ( $trust ) {
			$this->set_trusted_device( $user->ID );
		}
		Blocklist::reset( 'lf:' . IP::get() );
		Blocklist::reset( 'tfafail:' . $user->ID );
		Log::add( 'tfa_success', 'Zweiter Faktor bestätigt: ' . $method, array( 'user_id' => $user->ID, 'username' => $user->user_login ) );
		if ( 'backup' === $method ) {
			Log::add( 'backup_code_used', sprintf( 'Backup-Code verwendet (%d übrig)', self::backup_count( $user->ID ) ), array( 'severity' => Log::WARNING, 'user_id' => $user->ID, 'username' => $user->user_login ) );
		}
		do_action( 'wp_login', $user->user_login, $user );
		$this->bypass = false;

		$url = $this->final_redirect( $user, $redirect );
		if ( $return ) {
			return $url;
		}
		wp_safe_redirect( $url );
		exit;
	}

	/**
	 * Ziel nach Login (berücksichtigt login_redirect und WooCommerce).
	 *
	 * @param \WP_User $user     Benutzer.
	 * @param string   $redirect Gewünscht.
	 * @return string
	 */
	public function final_redirect( $user, $redirect ) {
		$requested = (string) $redirect;
		if ( '' === $requested ) {
			if ( user_can( $user, 'edit_posts' ) || user_can( $user, 'manage_woocommerce' ) ) {
				$redirect = admin_url();
			} elseif ( function_exists( 'wc_get_page_permalink' ) ) {
				$redirect = wc_get_page_permalink( 'myaccount' );
			} else {
				$redirect = home_url( '/' );
			}
		}
		$redirect = apply_filters( 'login_redirect', $redirect, $requested, $user );
		return wp_validate_redirect( $redirect, user_can( $user, 'read' ) ? admin_url() : home_url( '/' ) );
	}

	/* ---------------------------------------------------------------------
	 * Vertrauenswürdige Geräte
	 * ------------------------------------------------------------------- */

	/**
	 * Gerät vertrauen.
	 *
	 * @param int $user_id Benutzer.
	 */
	private function set_trusted_device( $user_id ) {
		$days    = (int) Settings::get( 'tfa_remember_days' );
		$expires = time() + $days * DAY_IN_SECONDS;
		$rand    = bin2hex( random_bytes( 16 ) );
		$payload = $user_id . '|' . $expires . '|' . $rand;
		$mac     = hash_hmac( 'sha256', $payload . '|' . $this->ua_hash(), wp_salt( 'auth' ) );

		$list   = $this->trusted_list( $user_id );
		$list[] = array(
			'id'      => hash( 'sha256', $rand ),
			'expires' => $expires,
			'created' => time(),
			'ip'      => IP::get(),
		);
		update_user_meta( $user_id, self::META_TRUSTED, array_slice( $list, -10 ) );
		$this->set_cookie( self::TRUST_COOKIE . '_' . $user_id, $payload . '|' . $mac, $expires );
	}

	/**
	 * Gültiges Vertrauens-Cookie?
	 *
	 * @param int $user_id Benutzer.
	 * @return bool
	 */
	private function trusted_device_valid( $user_id ) {
		if ( (int) Settings::get( 'tfa_remember_days' ) < 1 ) {
			return false;
		}
		$name = self::TRUST_COOKIE . '_' . $user_id;
		if ( empty( $_COOKIE[ $name ] ) ) {
			return false;
		}
		$parts = explode( '|', (string) wp_unslash( $_COOKIE[ $name ] ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		if ( 4 !== count( $parts ) ) {
			return false;
		}
		list( $uid, $expires, $rand, $mac ) = $parts;
		$payload                           = $uid . '|' . $expires . '|' . $rand;
		$expected                          = hash_hmac( 'sha256', $payload . '|' . $this->ua_hash(), wp_salt( 'auth' ) );
		if ( (int) $uid !== (int) $user_id || (int) $expires < time() || ! hash_equals( $expected, (string) $mac ) ) {
			return false;
		}
		$id = hash( 'sha256', $rand );
		foreach ( $this->trusted_list( $user_id ) as $entry ) {
			if ( hash_equals( $entry['id'], $id ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Liste (abgelaufene entfernt).
	 *
	 * @param int $user_id Benutzer.
	 * @return array
	 */
	public function trusted_list( $user_id ) {
		$list = get_user_meta( $user_id, self::META_TRUSTED, true );
		$list = is_array( $list ) ? $list : array();
		$now  = time();
		return array_values(
			array_filter(
				$list,
				static function ( $e ) use ( $now ) {
					return isset( $e['expires'] ) && $e['expires'] > $now;
				}
			)
		);
	}

	/**
	 * Alle vertrauenswürdigen Geräte widerrufen.
	 *
	 * @param int $user_id Benutzer.
	 */
	public static function revoke_trusted( $user_id ) {
		delete_user_meta( $user_id, self::META_TRUSTED );
	}

	/* ---------------------------------------------------------------------
	 * Backup-Codes
	 * ------------------------------------------------------------------- */

	/**
	 * Hash eines Backup-Codes.
	 *
	 * @param string $code Code.
	 * @return string
	 */
	private static function backup_hash( $code ) {
		$code = strtoupper( str_replace( array( '-', ' ' ), '', $code ) );
		return hash_hmac( 'sha256', $code, wp_salt( 'auth' ) . '|fgs-backup' );
	}

	/**
	 * 10 neue Backup-Codes erzeugen (alte werden ungültig).
	 *
	 * @param int $user_id Benutzer.
	 * @return string[] Klartext (nur einmal anzeigen!).
	 */
	public static function generate_backup_codes( $user_id ) {
		$alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
		$codes    = array();
		$hashes   = array();
		for ( $i = 0; $i < 10; $i++ ) {
			$raw = '';
			for ( $j = 0; $j < 8; $j++ ) {
				$raw .= $alphabet[ random_int( 0, strlen( $alphabet ) - 1 ) ];
			}
			// Mindestens ein Buchstabe, damit Codes nie wie TOTP aussehen.
			if ( ctype_digit( $raw ) ) {
				$raw[0] = 'K';
			}
			$codes[]  = substr( $raw, 0, 4 ) . '-' . substr( $raw, 4 );
			$hashes[] = self::backup_hash( $raw );
		}
		update_user_meta( $user_id, self::META_BACKUP, $hashes );
		return $codes;
	}

	/**
	 * Backup-Code einlösen (einmalig).
	 *
	 * @param int    $user_id Benutzer.
	 * @param string $code    Code.
	 * @return bool
	 */
	private function consume_backup_code( $user_id, $code ) {
		$hashes = get_user_meta( $user_id, self::META_BACKUP, true );
		if ( ! is_array( $hashes ) || ! $hashes ) {
			return false;
		}
		$needle = self::backup_hash( $code );
		$found  = null;
		foreach ( $hashes as $i => $hash ) {
			if ( hash_equals( (string) $hash, $needle ) ) {
				$found = $i;
			}
		}
		if ( null === $found || ! Blocklist::claim( 'bkp:' . $user_id . ':' . $needle, YEAR_IN_SECONDS ) ) {
			return false;
		}
		unset( $hashes[ $found ] );
		update_user_meta( $user_id, self::META_BACKUP, array_values( $hashes ) );
		return true;
	}

	/* ---------------------------------------------------------------------
	 * Einrichtung erzwingen
	 * ------------------------------------------------------------------- */

	/**
	 * Verbleibende Schonfrist in Sekunden (startet beim ersten Admin-Aufruf).
	 *
	 * @param \WP_User $user Benutzer.
	 * @return int
	 */
	public static function grace_left( $user ) {
		$until = (int) get_user_meta( $user->ID, self::META_GRACE, true );
		if ( ! $until ) {
			$until = time() + self::GRACE_DAYS * DAY_IN_SECONDS;
			update_user_meta( $user->ID, self::META_GRACE, $until );
		}
		return max( 0, $until - time() );
	}

	/**
	 * Nach Ablauf der Schonfrist nur noch die Profilseite erlauben.
	 */
	public function enforce_setup() {
		if ( ! is_user_logged_in() || wp_doing_ajax() || wp_doing_cron() ) {
			return;
		}
		$user = wp_get_current_user();
		if ( ! self::is_required( $user ) || self::user_has_2fa( $user->ID ) ) {
			return;
		}
		if ( self::grace_left( $user ) > 0 ) {
			return;
		}
		global $pagenow;
		if ( in_array( $pagenow, array( 'profile.php', 'admin-ajax.php' ), true ) ) {
			return;
		}
		wp_safe_redirect( admin_url( 'profile.php?fgs_setup=1#fgs-security' ) );
		exit;
	}

	/**
	 * Hinweis zur Einrichtung.
	 */
	public function setup_notice() {
		if ( ! is_user_logged_in() ) {
			return;
		}
		$user = wp_get_current_user();
		if ( ! self::is_required( $user ) || self::user_has_2fa( $user->ID ) ) {
			return;
		}
		$left = self::grace_left( $user );
		$text = $left > 0
			? sprintf( 'Für Ihr Konto ist eine Zwei-Faktor-Anmeldung vorgeschrieben. Bitte richten Sie diese innerhalb von %s ein.', esc_html( human_time_diff( time(), time() + $left ) ) )
			: 'Für Ihr Konto ist eine Zwei-Faktor-Anmeldung vorgeschrieben. Der Admin-Bereich ist bis zur Einrichtung gesperrt.';
		printf(
			'<div class="notice notice-%1$s"><p><strong>WP Firewall:</strong> %2$s <a href="%3$s" class="button button-primary" style="margin-left:8px">Jetzt einrichten</a></p></div>',
			$left > 0 ? 'warning' : 'error',
			$text, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			esc_url( admin_url( 'profile.php#fgs-security' ) )
		);
	}

	/**
	 * Alle 2FA-Daten eines Benutzers löschen.
	 *
	 * @param int $user_id Benutzer.
	 */
	public static function reset_user( $user_id ) {
		foreach ( array( self::META_TOTP, self::META_TOTP_LAST, self::META_EMAIL, self::META_BACKUP, self::META_TRUSTED, self::META_GRACE ) as $key ) {
			delete_user_meta( $user_id, $key );
		}
		Passkeys::delete_all_for_user( $user_id );
	}

	/**
	 * Tägliche Bereinigung abgelaufener Geräte-Einträge.
	 */
	public static function cleanup_expired_meta() {
		$users = get_users(
			array(
				'meta_key' => self::META_TRUSTED, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key
				'fields'   => 'ID',
				'number'   => 500,
			)
		);
		foreach ( $users as $uid ) {
			$list = self::instance()->trusted_list( (int) $uid );
			if ( $list ) {
				update_user_meta( (int) $uid, self::META_TRUSTED, $list );
			} else {
				delete_user_meta( (int) $uid, self::META_TRUSTED );
			}
		}
	}
}
