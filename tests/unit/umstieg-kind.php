<?php
// Kindprozess: stellt nach, was WordPress beim Start tut (mu-plugins, dann aktive Plugins), und meldet, ob die Firewall greift.
define( 'ABSPATH', '/tmp/wp/' );
define( 'WP_PLUGIN_DIR', $argv[1] . '/plugins' );
define( 'WPMU_PLUGIN_DIR', $argv[1] . '/mu' );
$GLOBALS['__aktiv'] = json_decode( (string) file_get_contents( $argv[1] . '/aktiv.json' ), true );
function get_option( $k, $d = false ) { return 'active_plugins' === $k ? $GLOBALS['__aktiv'] : $d; }
function is_multisite() { return false; }
function update_option() { return true; }
function do_action() {}
function add_action() {}
function wp_parse_args( $a, $d ) { return array_merge( $d, (array) $a ); }
function sanitize_textarea_field( $v ) { return trim( strip_tags( (string) $v ) ); }
function wp_salt() { return 'salt'; }
function wp_json_encode( $d, $f = 0 ) { return json_encode( $d, $f ); }
function wp_strip_all_tags( $s ) { return strip_tags( $s ); }
function esc_html( $s ) { return htmlspecialchars( $s ); }
function wp_cache_get() { return false; }
function wp_cache_set() {}
function wp_cache_delete() {}
function site_url( $p = '' ) { return home_url( $p ); }
function is_ssl() { return true; }
define( 'DAY_IN_SECONDS', 86400 );
define( 'HOUR_IN_SECONDS', 3600 );
define( 'MINUTE_IN_SECONDS', 60 );
define( 'AUTH_KEY', 'k' );
function add_filter() {}
function register_activation_hook() {}
function register_deactivation_hook() {}
function plugin_dir_url() { return 'https://x.example/'; }
function trailingslashit( $s ) { return rtrim( $s, '/' ) . '/'; }
function apply_filters( $h, $v ) { return $v; }
function wp_unslash( $v ) { return $v; }
function sanitize_key( $k ) { return $k; }
function sanitize_text_field( $v ) { return $v; }
function home_url( $p = '' ) { return 'https://x.example' . $p; }
function wp_parse_url( $u, $c = -1 ) { return parse_url( $u, $c ); }
function get_current_user_id() { return 0; }
$loader = array_filter( glob( WPMU_PLUGIN_DIR . '/*.php' ), 'is_file' );
sort( $loader );
foreach ( $loader as $f ) {
	require $f;
}
foreach ( $GLOBALS['__aktiv'] as $p ) {
	if ( is_readable( WP_PLUGIN_DIR . '/' . $p ) ) {
		require_once WP_PLUGIN_DIR . '/' . $p;
	}
}
if ( ! class_exists( 'FGShield\\Firewall' ) ) {
	echo 'AUS';
	exit;
}
$in  = array( 'path' => array(), 'query' => array( 'q' => FGShield\Firewall::normalize( '<script>alert(1)</script>' ) ), 'body' => array(), 'cookie' => array(), 'ua' => array() );
echo null !== FGShield\Firewall::instance()->evaluate( $in ) ? 'BLOCK' : 'DURCHGELASSEN';
exit;
