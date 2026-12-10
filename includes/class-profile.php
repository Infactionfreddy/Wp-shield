<?php
/**
 * Profilbereich „Sicherheit“: Einrichtung von TOTP, E-Mail-OTP, Passkeys, Backup-Codes.
 * Sicherheitsrelevante Änderungen verlangen das aktuelle Passwort (Schutz bei gestohlener Sitzung).
 *
 * @package FGShield
 */

namespace FGShield;

defined( 'ABSPATH' ) || exit;

/**
 * Profile.
 */
class Profile {

	/**
	 * Instanz.
	 *
	 * @var Profile|null
	 */
	private static $instance = null;

	/**
	 * Singleton.
	 *
	 * @return Profile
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
		if ( ! Settings::get( 'tfa_enabled' ) || ( defined( 'FGS_DISABLE_2FA' ) && FGS_DISABLE_2FA ) ) {
			return;
		}
		add_action( 'show_user_profile', array( $this, 'render' ), 1 );
		add_action( 'edit_user_profile', array( $this, 'render' ), 1 );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue' ) );

		foreach ( array( 'totp_begin', 'totp_confirm', 'totp_disable', 'email_toggle', 'backup_generate', 'trust_revoke', 'tfa_reset', 'passkey_only' ) as $action ) {
			add_action( 'wp_ajax_fgs_' . $action, array( $this, 'ajax_' . $action ) );
		}
	}

	/**
	 * Skripte.
	 *
	 * @param string $hook Seite.
	 */
	public function enqueue( $hook ) {
		if ( ! in_array( $hook, array( 'profile.php', 'user-edit.php' ), true ) ) {
			return;
		}
		wp_enqueue_style( 'fgs-admin', FGS_URL . 'assets/css/admin.css', array(), FGS_VERSION );
		wp_enqueue_script( 'fgs-qrcode', FGS_URL . 'assets/js/qrcode.js', array(), FGS_VERSION, true );
		wp_enqueue_script( 'fgs-passkeys', FGS_URL . 'assets/js/passkeys.js', array(), FGS_VERSION, true );
		wp_localize_script(
			'fgs-passkeys',
			'FGS_PK',
			array(
				'ajax'      => admin_url( 'admin-ajax.php' ),
				'supported' => 'Ihr Browser unterstützt keine Passkeys.',
				'cancelled' => 'Vorgang abgebrochen.',
				'working'   => 'Bitte bestätigen Sie mit Ihrem Gerät …',
			)
		);
		wp_enqueue_script( 'fgs-profile', FGS_URL . 'assets/js/profile.js', array( 'fgs-qrcode', 'fgs-passkeys' ), FGS_VERSION, true );
	}

	/**
	 * Abschnitt rendern.
	 *
	 * @param \WP_User $user Benutzer.
	 */
	public function render( $user ) {
		$is_self  = get_current_user_id() === (int) $user->ID;
		$required = Two_Factor::is_required( $user );
		$has      = Two_Factor::user_has_2fa( $user->ID );
		$nonce    = wp_create_nonce( 'fgs_profile' );
		$backups  = Two_Factor::backup_count( $user->ID );
		$trusted  = count( Two_Factor::instance()->trusted_list( $user->ID ) );
		?>
		<h2 id="fgs-security">Sicherheit: Zwei-Faktor-Anmeldung &amp; Passkeys</h2>
		<div class="fgs-profile" id="fgs-profile" data-nonce="<?php echo esc_attr( $nonce ); ?>" data-user="<?php echo (int) $user->ID; ?>" data-self="<?php echo $is_self ? '1' : '0'; ?>">

			<div class="fgs-status <?php echo $has ? 'fgs-status-ok' : ( $required ? 'fgs-status-bad' : 'fgs-status-warn' ); ?>">
				<?php if ( $has ) : ?>
					<strong>Zwei-Faktor-Anmeldung ist aktiv.</strong>
				<?php elseif ( $required ) : ?>
					<strong>Zwei-Faktor-Anmeldung ist für diese Rolle vorgeschrieben, aber noch nicht eingerichtet.</strong>
				<?php else : ?>
					<strong>Zwei-Faktor-Anmeldung ist nicht eingerichtet.</strong> Empfohlen: Passkey oder Authenticator-App.
				<?php endif; ?>
			</div>

			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><label for="fgs-confirm-password">Passwort bestätigen</label></th>
					<td>
						<input type="password" id="fgs-confirm-password" class="regular-text" autocomplete="current-password">
						<p class="description"><?php echo $is_self ? 'Ihr aktuelles Passwort' : 'Ihr eigenes Administrator-Passwort'; ?> – erforderlich für Änderungen in diesem Abschnitt.</p>
					</td>
				</tr>

				<?php if ( Settings::get( 'tfa_allow_passkey' ) ) : ?>
				<tr id="fgs-passkeys">
					<th scope="row">Passkeys</th>
					<td>
						<p class="description">Anmeldung per Face ID, Touch ID, Windows Hello, Android oder Sicherheitsschlüssel – phishing-resistent und ohne Code.</p>
						<table class="widefat striped fgs-pk-table">
							<thead><tr><th>Name</th><th>Erstellt</th><th>Zuletzt verwendet</th><th>Typ</th><th></th></tr></thead>
							<tbody id="fgs-passkey-rows"><?php echo $this->passkey_rows( $user->ID ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped ?></tbody>
						</table>
						<?php if ( $is_self ) : ?>
							<p><button type="button" class="button button-primary" data-fgs-passkey-add data-nonce="<?php echo esc_attr( $nonce ); ?>">Passkey hinzufügen</button></p>
						<?php endif; ?>
						<p class="fgs-passkey-status" aria-live="polite"></p>
					</td>
				</tr>
				<?php endif; ?>

				<?php if ( Settings::get( 'tfa_allow_passkey' ) && Settings::get( 'passkey_passwordless' ) ) : ?>
				<tr id="fgs-passkey-only">
					<th scope="row">Nur mit Passkey anmelden</th>
					<td>
						<?php
						$only  = (bool) get_user_meta( $user->ID, Passkeys::META_ONLY, true );
						$min   = Passkeys::only_min();
						$count = Passkeys::count_for_user( $user->ID );
						?>
						<p><span class="fgs-badge <?php echo $only ? 'fgs-badge-ok' : ''; ?>"><?php echo $only ? 'Aktiv' : 'Aus'; ?></span>
						<?php if ( $only || ( $is_self && $count >= $min ) ) : ?>
							<button type="button" class="button" data-fgs-action="passkey_only" data-enable="<?php echo $only ? '0' : '1'; ?>"><?php echo $only ? 'Passwort-Anmeldung wieder erlauben' : 'Einschalten'; ?></button>
						<?php endif; ?></p>
						<p class="description">Mit dieser Einstellung wird die Anmeldung mit Benutzername und Passwort für dieses Konto abgewiesen; nur noch „Mit Passkey anmelden“ funktioniert.
						<?php if ( ! $only && $count < $min ) : ?>
							<strong>Erst ab <?php echo (int) $min; ?> Passkeys möglich</strong> (z. B. Handy und Computer), damit Sie bei einem verlorenen Gerät nicht ausgesperrt werden.
						<?php endif; ?>
						Notfall: <code>define( 'FGS_DISABLE_PASSKEY_ONLY', true );</code> in der wp-config.php hebt die Einstellung für alle auf.</p>
					</td>
				</tr>
				<?php endif; ?>

				<?php if ( Settings::get( 'tfa_allow_totp' ) ) : ?>
				<tr>
					<th scope="row">Authenticator-App</th>
					<td>
						<?php if ( Two_Factor::has_totp( $user->ID ) ) : ?>
							<p><span class="fgs-badge fgs-badge-ok">Aktiv</span>
							<button type="button" class="button" data-fgs-action="totp_disable">Entfernen</button></p>
						<?php elseif ( $is_self ) : ?>
							<p class="description">Google Authenticator, Microsoft Authenticator, 1Password, Bitwarden, Apple Passwörter u. a.</p>
							<p><button type="button" class="button" data-fgs-action="totp_begin">Einrichten</button></p>
							<div class="fgs-totp-setup" hidden>
								<ol>
									<li>QR-Code mit der App scannen (oder Schlüssel manuell eingeben).</li>
									<li>Den angezeigten 6-stelligen Code eingeben.</li>
								</ol>
								<div class="fgs-qr"></div>
								<p><code class="fgs-secret"></code></p>
								<p>
									<input type="text" class="fgs-totp-code" inputmode="numeric" autocomplete="one-time-code" maxlength="7" placeholder="123456">
									<button type="button" class="button button-primary" data-fgs-action="totp_confirm">Bestätigen &amp; aktivieren</button>
								</p>
							</div>
						<?php else : ?>
							<p>Nicht eingerichtet.</p>
						<?php endif; ?>
					</td>
				</tr>
				<?php endif; ?>

				<?php if ( Settings::get( 'tfa_allow_email' ) ) : ?>
				<tr>
					<th scope="row">Code per E-Mail</th>
					<td>
						<?php $email_on = (bool) get_user_meta( $user->ID, Two_Factor::META_EMAIL, true ); ?>
						<p>
							<span class="fgs-badge <?php echo $email_on ? 'fgs-badge-ok' : ''; ?>"><?php echo $email_on ? 'Aktiv' : 'Aus'; ?></span>
							<?php if ( $is_self || $email_on ) : ?>
								<button type="button" class="button" data-fgs-action="email_toggle" data-enable="<?php echo $email_on ? '0' : '1'; ?>"><?php echo $email_on ? 'Deaktivieren' : 'Aktivieren'; ?></button>
							<?php endif; ?>
						</p>
						<p class="description">Code wird an <?php echo esc_html( $user->user_email ); ?> gesendet. Weniger sicher als App oder Passkey – nur als Ergänzung empfohlen.</p>
					</td>
				</tr>
				<?php endif; ?>

				<tr>
					<th scope="row">Backup-Codes</th>
					<td>
						<p><?php echo (int) $backups; ?> von 10 Codes verfügbar.
						<?php if ( $is_self ) : ?>
							<button type="button" class="button" data-fgs-action="backup_generate">Neue Codes erzeugen</button>
						<?php endif; ?></p>
						<p class="description">Einmal-Codes für den Notfall (Handy verloren). Neue Codes machen alte ungültig.</p>
						<div class="fgs-backup-codes" hidden></div>
					</td>
				</tr>

				<?php if ( (int) Settings::get( 'tfa_remember_days' ) > 0 ) : ?>
				<tr>
					<th scope="row">Vertrauenswürdige Geräte</th>
					<td><p><?php echo (int) $trusted; ?> Gerät(e). <button type="button" class="button" data-fgs-action="trust_revoke">Alle widerrufen</button></p></td>
				</tr>
				<?php endif; ?>

				<?php if ( ! $is_self && current_user_can( 'edit_user', $user->ID ) ) : ?>
				<tr>
					<th scope="row">Administrator</th>
					<td>
						<button type="button" class="button button-link-delete" data-fgs-action="tfa_reset">Zwei-Faktor &amp; Passkeys vollständig zurücksetzen</button>
						<p class="description">Nur verwenden, wenn der Benutzer keinen Zugriff mehr auf seine Faktoren hat (Identität vorher prüfen!).</p>
					</td>
				</tr>
				<?php endif; ?>
			</table>
			<p class="fgs-profile-msg" aria-live="polite"></p>
		</div>
		<?php
	}

	/**
	 * Tabellenzeilen der Passkeys.
	 *
	 * @param int $user_id Benutzer.
	 * @return string
	 */
	public function passkey_rows( $user_id ) {
		$rows = Passkeys::list_for_user( $user_id );
		if ( ! $rows ) {
			return '<tr><td colspan="5"><em>Noch keine Passkeys registriert.</em></td></tr>';
		}
		$fmt = get_option( 'date_format' ) . ' ' . get_option( 'time_format' );
		$out = '';
		foreach ( $rows as $r ) {
			$type = $r['backup_eligible'] ? 'Synchronisiert (iCloud/Google/…)' : 'Gerätegebunden';
			if ( false !== strpos( (string) $r['transports'], 'usb' ) || false !== strpos( (string) $r['transports'], 'nfc' ) ) {
				$type = 'Sicherheitsschlüssel';
			}
			$out .= sprintf(
				'<tr><td>%1$s</td><td>%2$s</td><td>%3$s</td><td>%4$s</td><td class="fgs-actions"><button type="button" class="button-link" data-fgs-pk-rename="%5$d">Umbenennen</button> | <button type="button" class="button-link button-link-delete" data-fgs-pk-delete="%5$d">Entfernen</button></td></tr>',
				esc_html( $r['name'] ),
				esc_html( wp_date( $fmt, (int) $r['created'] ) ),
				$r['last_used'] ? esc_html( wp_date( $fmt, (int) $r['last_used'] ) ) : '–',
				esc_html( $type ),
				(int) $r['id']
			);
		}
		return $out;
	}

	/* ---------------------------------------------------------------------
	 * AJAX
	 * ------------------------------------------------------------------- */

	/**
	 * Gemeinsame Prüfung: Nonce, Zielbenutzer, Rechte, optional Passwort.
	 *
	 * @param bool $self_only     Nur eigenes Konto.
	 * @param bool $need_password Passwort verlangen.
	 * @return \WP_User Zielbenutzer.
	 */
	public static function guard( $self_only, $need_password ) {
		check_ajax_referer( 'fgs_profile', 'nonce' );
		$current = wp_get_current_user();
		$target  = isset( $_POST['user_id'] ) ? (int) $_POST['user_id'] : (int) $current->ID;
		if ( $self_only && $target !== (int) $current->ID ) {
			wp_send_json_error( array( 'message' => 'Nur für das eigene Konto möglich.' ), 403 );
		}
		if ( $target !== (int) $current->ID && ! current_user_can( 'edit_user', $target ) ) {
			wp_send_json_error( array( 'message' => 'Keine Berechtigung.' ), 403 );
		}
		if ( $need_password ) {
			// WordPress hasht Passwörter geslasht, so wie sie in $_POST stehen (wp_signon, edit_user, Passwort-Reset);
			// per WP-CLI/REST gesetzte dagegen ohne Slashes. Bei ' " \ im Passwort daher beide Formen prüfen.
			$raw  = isset( $_POST['password'] ) ? (string) $_POST['password'] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized,WordPress.Security.ValidatedSanitizedInput.MissingUnslash
			$pass = wp_unslash( $raw );
			if ( Login_Guard::instance()->is_locked() ) {
				wp_send_json_error( array( 'message' => 'Zu viele Fehlversuche. Bitte später erneut versuchen.' ), 429 );
			}
			$ok = '' !== $pass && ( wp_check_password( $pass, $current->user_pass, $current->ID ) || ( $raw !== $pass && wp_check_password( $raw, $current->user_pass, $current->ID ) ) );
			if ( ! $ok ) {
				Login_Guard::instance()->register_failure( $current->user_login, 'profile-password' );
				wp_send_json_error( array( 'message' => 'Bitte geben Sie oben Ihr korrektes aktuelles Passwort ein.' ), 403 );
			}
		}
		$user = get_userdata( $target );
		if ( ! $user ) {
			wp_send_json_error( array( 'message' => 'Benutzer nicht gefunden.' ), 404 );
		}
		return $user;
	}

	/**
	 * TOTP-Einrichtung starten.
	 */
	public function ajax_totp_begin() {
		$user   = self::guard( true, true );
		$secret = Totp::generate_secret();
		set_transient( 'fgs_totp_setup_' . $user->ID, Crypto::encrypt( $secret ), 15 * MINUTE_IN_SECONDS );
		$issuer = apply_filters( 'fgs_totp_issuer', wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ?: wp_parse_url( home_url(), PHP_URL_HOST ) );
		wp_send_json_success(
			array(
				'secret' => trim( chunk_split( $secret, 4, ' ' ) ),
				'uri'    => Totp::uri( $secret, $user->user_email ? $user->user_email : $user->user_login, $issuer ),
			)
		);
	}

	/**
	 * TOTP bestätigen und aktivieren.
	 */
	public function ajax_totp_confirm() {
		$user   = self::guard( true, false );
		$secret = Crypto::decrypt( (string) get_transient( 'fgs_totp_setup_' . $user->ID ) );
		$code   = isset( $_POST['code'] ) ? sanitize_text_field( wp_unslash( $_POST['code'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		if ( ! $secret ) {
			wp_send_json_error( array( 'message' => 'Einrichtung abgelaufen. Bitte neu starten.' ), 400 );
		}
		$step = Totp::verify( $secret, $code, 0 );
		if ( false === $step ) {
			wp_send_json_error( array( 'message' => 'Der Code stimmt nicht. Bitte Uhrzeit des Handys prüfen und erneut versuchen.' ), 400 );
		}
		update_user_meta( $user->ID, Two_Factor::META_TOTP, Crypto::encrypt( $secret ) );
		update_user_meta( $user->ID, Two_Factor::META_TOTP_LAST, $step );
		delete_transient( 'fgs_totp_setup_' . $user->ID );
		delete_user_meta( $user->ID, Two_Factor::META_GRACE );
		Log::add( 'tfa_enabled', 'Authenticator-App eingerichtet', array( 'user_id' => $user->ID ) );

		$codes = Two_Factor::backup_count( $user->ID ) ? array() : Two_Factor::generate_backup_codes( $user->ID );
		wp_send_json_success( array( 'codes' => $codes, 'reload' => empty( $codes ) ) );
	}

	/**
	 * TOTP entfernen.
	 */
	public function ajax_totp_disable() {
		$user = self::guard( false, true );
		delete_user_meta( $user->ID, Two_Factor::META_TOTP );
		delete_user_meta( $user->ID, Two_Factor::META_TOTP_LAST );
		Log::add( 'tfa_disabled', 'Authenticator-App entfernt', array( 'severity' => Log::WARNING, 'user_id' => $user->ID, 'data' => array( 'by' => get_current_user_id() ) ) );
		wp_send_json_success( array( 'reload' => true ) );
	}

	/**
	 * „Nur mit Passkey anmelden“ ein-/ausschalten. Einschalten nur für das eigene Konto und nur mit genug Passkeys;
	 * Ausschalten darf auch ein Administrator (mit seinem Passwort).
	 */
	public function ajax_passkey_only() {
		$enable = ! empty( $_POST['enable'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$user   = self::guard( $enable, true );
		if ( $enable ) {
			if ( ! Settings::get( 'passkey_passwordless' ) ) {
				wp_send_json_error( array( 'message' => 'Die passwortlose Anmeldung ist in den Einstellungen ausgeschaltet.' ), 400 );
			}
			if ( Passkeys::count_for_user( $user->ID ) < Passkeys::only_min() ) {
				wp_send_json_error( array( 'message' => sprintf( 'Bitte zuerst mindestens %d Passkeys einrichten.', Passkeys::only_min() ) ), 400 );
			}
			global $wpdb;
			$probe = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->prefix}fgs_log WHERE event = 'passkey_login' AND user_id = %d AND created > %d", $user->ID, time() - 30 * DAY_IN_SECONDS ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
			if ( ! $probe ) {
				wp_send_json_error( array( 'message' => 'Bitte melden Sie sich zuerst einmal über „Mit Passkey anmelden“ auf der Anmeldeseite an (Test, dass Ihre Passkeys ohne Passwort funktionieren). Danach lässt sich das einschalten.' ), 400 );
			}
			update_user_meta( $user->ID, Passkeys::META_ONLY, 1 );
			Log::add( 'tfa_enabled', 'Anmeldung nur mit Passkey eingeschaltet', array( 'severity' => Log::WARNING, 'user_id' => $user->ID, 'username' => $user->user_login ) );
		} else {
			if ( get_current_user_id() !== $user->ID && ! current_user_can( 'manage_options' ) ) {
				wp_send_json_error( array( 'message' => 'Nur Administratoren dürfen die Passkey-Pflicht eines anderen Kontos aufheben.' ), 403 );
			}
			delete_user_meta( $user->ID, Passkeys::META_ONLY );
			Log::add( 'tfa_disabled', 'Anmeldung nur mit Passkey ausgeschaltet', array( 'severity' => Log::WARNING, 'user_id' => $user->ID, 'username' => $user->user_login, 'data' => array( 'by' => get_current_user_id() ) ) );
		}
		wp_send_json_success( array( 'reload' => true ) );
	}

	/**
	 * E-Mail-OTP an/aus. Aktivierung erst nach Bestätigung eines zugeschickten Codes
	 * (stellt sicher, dass die Adresse erreichbar ist und dem Kontoinhaber gehört).
	 */
	public function ajax_email_toggle() {
		$enable = ! empty( $_POST['enable'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$code   = isset( $_POST['code'] ) ? preg_replace( '/\D/', '', sanitize_text_field( wp_unslash( $_POST['code'] ) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing

		if ( ! $enable ) {
			$user = self::guard( false, true );
			delete_user_meta( $user->ID, Two_Factor::META_EMAIL );
			Log::add( 'tfa_disabled', 'E-Mail-Code deaktiviert', array( 'severity' => Log::WARNING, 'user_id' => $user->ID ) );
			wp_send_json_success( array( 'reload' => true ) );
		}

		$key = 'fgs_email_verify_' . get_current_user_id();
		if ( '' === $code ) {
			// Schritt 1: Passwort prüfen, Bestätigungscode senden.
			$user    = self::guard( true, true );
			$pending = get_transient( $key );
			if ( is_array( $pending ) && time() - (int) $pending['sent'] < 30 ) {
				wp_send_json_error( array( 'message' => 'Bitte 30 Sekunden warten, bevor ein neuer Code angefordert wird.' ), 429 );
			}
			$plain = str_pad( (string) random_int( 0, 999999 ), 6, '0', STR_PAD_LEFT );
			set_transient(
				$key,
				array(
					'hash'  => hash_hmac( 'sha256', $plain, wp_salt( 'auth' ) . '|email-verify|' . $user->ID ),
					'sent'  => time(),
					'tries' => 0,
				),
				10 * MINUTE_IN_SECONDS
			);
			$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
			$sent = wp_mail( $user->user_email, sprintf( '[%s] Bestätigungscode: %s', $site, $plain ), sprintf( "Hallo %s,\n\nIhr Code zum Aktivieren der Anmeldung per E-Mail-Code lautet: %s\n\nEr ist 10 Minuten gültig. Wenn Sie das nicht angefordert haben, ändern Sie bitte Ihr Passwort.", $user->display_name, $plain ) );
			if ( ! $sent ) {
				delete_transient( $key );
				wp_send_json_error( array( 'message' => 'Die E-Mail konnte nicht gesendet werden. Bitte Mailversand prüfen (Werkzeuge → Testmail).' ), 500 );
			}
			wp_send_json_success( array( 'need_code' => true, 'message' => 'Bestätigungscode wurde an ' . $user->user_email . ' gesendet.' ) );
		}

		// Schritt 2: Code prüfen.
		$user    = self::guard( true, false );
		$pending = get_transient( $key );
		if ( ! is_array( $pending ) ) {
			wp_send_json_error( array( 'message' => 'Code abgelaufen. Bitte neu anfordern.' ), 400 );
		}
		$pending['tries']++;
		if ( $pending['tries'] > 5 ) {
			delete_transient( $key );
			wp_send_json_error( array( 'message' => 'Zu viele falsche Eingaben. Bitte neu anfordern.' ), 429 );
		}
		if ( ! hash_equals( $pending['hash'], hash_hmac( 'sha256', $code, wp_salt( 'auth' ) . '|email-verify|' . $user->ID ) ) ) {
			set_transient( $key, $pending, 10 * MINUTE_IN_SECONDS );
			wp_send_json_error( array( 'message' => 'Der Code ist falsch.', 'need_code' => true ), 400 );
		}
		delete_transient( $key );
		update_user_meta( $user->ID, Two_Factor::META_EMAIL, 1 );
		delete_user_meta( $user->ID, Two_Factor::META_GRACE );
		Log::add( 'tfa_enabled', 'E-Mail-Code aktiviert (Adresse bestätigt)', array( 'user_id' => $user->ID ) );
		$codes = Two_Factor::backup_count( $user->ID ) ? array() : Two_Factor::generate_backup_codes( $user->ID );
		wp_send_json_success( array( 'codes' => $codes, 'reload' => empty( $codes ) ) );
	}

	/**
	 * Neue Backup-Codes.
	 */
	public function ajax_backup_generate() {
		$user  = self::guard( true, true );
		$codes = Two_Factor::generate_backup_codes( $user->ID );
		Log::add( 'tfa_enabled', 'Neue Backup-Codes erzeugt', array( 'user_id' => $user->ID ) );
		wp_send_json_success( array( 'codes' => $codes ) );
	}

	/**
	 * Vertrauenswürdige Geräte widerrufen.
	 */
	public function ajax_trust_revoke() {
		$user = self::guard( false, false );
		Two_Factor::revoke_trusted( $user->ID );
		wp_send_json_success( array( 'reload' => true ) );
	}

	/**
	 * Admin: alles zurücksetzen.
	 */
	public function ajax_tfa_reset() {
		$user = self::guard( false, true );
		if ( (int) $user->ID === get_current_user_id() ) {
			wp_send_json_error( array( 'message' => 'Für das eigene Konto bitte die einzelnen Methoden entfernen.' ), 400 );
		}
		Two_Factor::reset_user( $user->ID );
		Log::add( 'tfa_reset', 'Zwei-Faktor für ' . $user->user_login . ' zurückgesetzt', array( 'severity' => Log::CRITICAL, 'data' => array( 'target' => $user->ID ) ) );
		wp_send_json_success( array( 'reload' => true ) );
	}
}
