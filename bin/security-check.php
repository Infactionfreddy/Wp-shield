<?php
/**
 * FG Shield – projektspezifische Sicherheitsprüfung (läuft in CI).
 *
 * Prüft Invarianten, die generische Scanner nicht kennen:
 *  1. Jeder AJAX-Handler prüft Nonce bzw. nutzt den Profil-Guard (Ausnahmen sind begründet gelistet).
 *  2. Jeder admin-post-Handler ruft $this->verify() (Capability + Nonce).
 *  3. Keine gefährlichen Funktionen im Plugin-Code (eval, unserialize, exec …).
 *  4. Keine Superglobals direkt in Ausgaben oder SQL-Aufrufen.
 *  5. Jede PHP-Datei ist gegen Direktaufruf geschützt.
 *  6. Keine Debug-Ausgaben.
 *  7. Versionsangaben sind konsistent, Update-Schlüssel ist gültig.
 *  8. Jedes Verzeichnis hat eine index.php (kein Directory Listing).
 *
 * Aufruf: php bin/security-check.php
 *
 * @package FGShield
 */

$root   = dirname( __DIR__ );
$errors = array();
$notes  = array();

/**
 * Fehler melden.
 *
 * @param string $file Datei.
 * @param int    $line Zeile.
 * @param string $msg  Meldung.
 */
function fgs_fail( $file, $line, $msg ) {
	global $errors, $root;
	$errors[] = sprintf( '%s:%d  %s', str_replace( $root . '/', '', $file ), $line, $msg );
}

$files = array();
$it    = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ) );
foreach ( $it as $f ) {
	$rel = str_replace( $root . '/', '', $f->getPathname() );
	if ( preg_match( '#^(vendor|tests|bin|dist|node_modules|\.git)/#', $rel ) ) {
		continue;
	}
	if ( 'php' === $f->getExtension() ) {
		$files[] = $f->getPathname();
	}
}
sort( $files );

// Begründete Ausnahmen für AJAX ohne Nonce (anonyme Passkey-Anmeldung: CSRF ist hier wirkungslos,
// da eine gültige WebAuthn-Signatur des Authenticators erforderlich ist).
$ajax_exceptions = array( 'ajax_login_options', 'ajax_login_verify' );

/**
 * Methoden einer Datei mit Rumpf ermitteln.
 *
 * @param string $code Quelltext.
 * @return array name => [line, body]
 */
function fgs_methods( $code ) {
	$tokens  = token_get_all( $code );
	$methods = array();
	$count   = count( $tokens );
	for ( $i = 0; $i < $count; $i++ ) {
		if ( is_array( $tokens[ $i ] ) && T_FUNCTION === $tokens[ $i ][0] ) {
			$j = $i + 1;
			while ( $j < $count && is_array( $tokens[ $j ] ) && T_WHITESPACE === $tokens[ $j ][0] ) {
				$j++;
			}
			if ( ! is_array( $tokens[ $j ] ) || T_STRING !== $tokens[ $j ][0] ) {
				continue;
			}
			$name = $tokens[ $j ][1];
			$line = $tokens[ $j ][2];
			while ( $j < $count && '{' !== $tokens[ $j ] && ';' !== $tokens[ $j ] ) {
				$j++;
			}
			if ( $j >= $count || ';' === $tokens[ $j ] ) {
				continue;
			}
			$depth = 0;
			$body  = '';
			for ( ; $j < $count; $j++ ) {
				$t     = $tokens[ $j ];
				$text  = is_array( $t ) ? $t[1] : $t;
				$body .= $text;
				if ( '{' === $text || ( is_array( $t ) && in_array( $t[0], array( T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES ), true ) ) ) {
					$depth++;
				} elseif ( '}' === $text ) {
					$depth--;
					if ( 0 === $depth ) {
						break;
					}
				}
			}
			$methods[ $name ] = array( $line, $body );
		}
	}
	return $methods;
}

$version_header = null;
$version_const  = null;

foreach ( $files as $file ) {
	$code    = (string) file_get_contents( $file );
	$lines   = explode( "\n", $code );
	$rel     = str_replace( $root . '/', '', $file );
	$methods = fgs_methods( $code );

	// 5. Direktaufruf-Schutz.
	$is_index = 'index.php' === basename( $file );
	if ( ! $is_index && ! preg_match( "/defined\(\s*'(ABSPATH|WP_UNINSTALL_PLUGIN)'\s*\)\s*\|\|\s*exit/", $code ) ) {
		fgs_fail( $file, 1, 'Kein Schutz gegen Direktaufruf (defined( \'ABSPATH\' ) || exit;)' );
	}

	foreach ( $lines as $n => $line ) {
		$ln   = $n + 1;
		$trim = ltrim( $line );
		if ( '' === $trim || 0 === strpos( $trim, '//' ) || 0 === strpos( $trim, '*' ) || 0 === strpos( $trim, '/*' ) ) {
			continue;
		}
		// 3. Gefährliche Funktionen.
		if ( preg_match( '/(?<![\w>:$\'"])(eval|unserialize|create_function|shell_exec|passthru|proc_open|popen|system|exec|assert|extract)\s*\(/', $line, $m ) ) {
			fgs_fail( $file, $ln, 'Gefährliche Funktion: ' . $m[1] . '()' );
		}
		// 4. Superglobals direkt ausgegeben.
		if ( preg_match( '/\b(echo|print|printf)\b[^;]*\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\b/', $line ) ) {
			fgs_fail( $file, $ln, 'Superglobal direkt in Ausgabe' );
		}
		// 4. Superglobals in SQL.
		if ( preg_match( '/\$wpdb->(query|get_var|get_row|get_results|get_col)\s*\([^;]*\$_(GET|POST|REQUEST|COOKIE|SERVER)/', $line ) ) {
			fgs_fail( $file, $ln, 'Superglobal direkt in SQL-Aufruf' );
		}
		// 4. Interpolierte Variablen in SQL ohne prepare (Tabellennamen ausgenommen).
		if ( preg_match( '/\$wpdb->(query|get_var|get_row|get_results|get_col)\s*\(\s*"([^"]*)"/', $line, $m ) && preg_match( '/\{?\$(?!wpdb->prefix|table\b|wpdb->options|wpdb->usermeta|p\b)[a-z_]+/i', $m[2] ) ) {
			fgs_fail( $file, $ln, 'SQL mit interpolierter Variable ohne $wpdb->prepare()' );
		}
		// 6. Debug-Ausgaben.
		if ( preg_match( '/\b(var_dump|print_r|var_export|debug_print_backtrace|error_log)\s*\(/', $line, $m ) ) {
			fgs_fail( $file, $ln, 'Debug-Funktion im Plugin-Code: ' . $m[1] . '()' );
		}
	}

	// 1. AJAX-Handler.
	if ( preg_match_all( "/add_action\(\s*'wp_ajax_(nopriv_)?([a-z0-9_]+)'\s*,\s*array\(\s*\\\$this\s*,\s*'([a-z0-9_]+)'\s*\)|add_action\(\s*'wp_ajax_[a-z0-9_]*'\s*\.\s*\\\$action\s*,\s*array\(\s*\\\$this\s*,\s*'ajax_'\s*\.\s*\\\$action\s*\)/", $code, $mm, PREG_SET_ORDER ) ) {
		foreach ( $mm as $m ) {
			$handlers = array();
			if ( ! empty( $m[3] ) ) {
				$handlers[] = $m[3];
			} else {
				foreach ( array_keys( $methods ) as $name ) {
					if ( 0 === strpos( $name, 'ajax_' ) ) {
						$handlers[] = $name;
					}
				}
			}
			foreach ( $handlers as $h ) {
				if ( in_array( $h, $ajax_exceptions, true ) ) {
					continue;
				}
				if ( ! isset( $methods[ $h ] ) ) {
					fgs_fail( $file, 1, "AJAX-Handler $h nicht gefunden" );
					continue;
				}
				if ( ! preg_match( '/check_ajax_referer\s*\(|Profile::guard\s*\(|self::guard\s*\(/', $methods[ $h ][1] ) ) {
					fgs_fail( $file, $methods[ $h ][0], "AJAX-Handler $h ohne Nonce-/Rechteprüfung" );
				}
			}
		}
	}

	// 2. admin-post-Handler.
	foreach ( $methods as $name => $info ) {
		if ( 0 === strpos( $name, 'handle_' ) && false !== strpos( $rel, 'class-admin.php' ) ) {
			$has_cap   = preg_match( '/\$this->(verify|require_cap)\(/', $info[1] );
			$has_nonce = preg_match( '/\$this->verify\(\s*\'fgs_|check_admin_referer\(\s*\'fgs_/', $info[1] );
			if ( ! $has_cap || ! $has_nonce ) {
				fgs_fail( $file, $info[0], "admin-post-Handler $name ohne Rechte- und Nonce-Prüfung" );
			}
		}
	}

	if ( 'fg-shield.php' === $rel ) {
		if ( preg_match( '/^\s*\*\s*Version:\s*([0-9.]+)/m', $code, $m ) ) {
			$version_header = $m[1];
		}
		if ( preg_match( "/define\(\s*'FGS_VERSION',\s*'([0-9.]+)'/", $code, $m ) ) {
			$version_const = $m[1];
		}
	}
	if ( 'includes/class-updater.php' === $rel ) {
		if ( ! preg_match_all( "/'([A-Za-z0-9+\/]{43}=)'/", $code, $keys ) ) {
			fgs_fail( $file, 1, 'Kein öffentlicher Update-Schlüssel gefunden' );
		} else {
			foreach ( $keys[1] as $k ) {
				if ( 32 !== strlen( (string) base64_decode( $k, true ) ) ) {
					fgs_fail( $file, 1, 'Ungültiger Ed25519-Schlüssel: ' . $k );
				}
			}
		}
	}
}

// 7. Versionen.
$readme = (string) @file_get_contents( $root . '/readme.txt' );
$stable = preg_match( '/^Stable tag:\s*([0-9.]+)/mi', $readme, $m ) ? $m[1] : null;
if ( ! $version_header || $version_header !== $version_const || $version_header !== $stable ) {
	$errors[] = sprintf( 'Versionen inkonsistent: Header=%s, FGS_VERSION=%s, readme Stable tag=%s', $version_header, $version_const, $stable );
}
$notes[] = 'Version ' . $version_header;

// 8. index.php in allen Plugin-Verzeichnissen.
$dirs = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ), RecursiveIteratorIterator::SELF_FIRST );
foreach ( $dirs as $d ) {
	$rel = str_replace( $root . '/', '', $d->getPathname() );
	if ( $d->isDir() && ! preg_match( '#^(vendor|tests|bin|dist|node_modules|\.git|\.github)(/|$)#', $rel ) && ! file_exists( $d->getPathname() . '/index.php' ) ) {
		$errors[] = $rel . '/  ohne index.php (Directory Listing möglich)';
	}
}

echo 'FG Shield Sicherheitsprüfung – ' . count( $files ) . " PHP-Dateien, " . implode( ', ', $notes ) . "\n";
if ( $errors ) {
	echo "\n" . count( $errors ) . " Problem(e):\n  - " . implode( "\n  - ", $errors ) . "\n";
	exit( 1 );
}
echo "Keine Probleme gefunden.\n";
exit( 0 );
