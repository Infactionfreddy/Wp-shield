<?php
/**
 * Mini-CLI für E2E-Tests: php wpcli.php '<php code>'
 * WP_ROOT (Umgebung) = WordPress-Verzeichnis, WP_URL = Website-URL.
 */
$root = getenv( 'WP_ROOT' ) ?: '/var/www/html';
$url  = parse_url( getenv( 'WP_URL' ) ?: 'http://localhost:8088' );
$_SERVER['HTTP_HOST']   = $url['host'] . ( isset( $url['port'] ) ? ':' . $url['port'] : '' );
$_SERVER['SERVER_NAME'] = $url['host'];
$_SERVER['REQUEST_URI'] = '/';
require rtrim( $root, '/' ) . '/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/admin.php';
eval( $argv[1] ); // phpcs:ignore Squiz.PHP.Eval.Discouraged -- nur Testumgebung.
