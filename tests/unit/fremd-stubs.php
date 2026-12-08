<?php
// Stubs für test-fremd.php: Zähler/Sperrliste/Log im Speicher, deny() wirft statt zu beenden.
namespace FGShield {
	if ( ! class_exists( __NAMESPACE__ . '\Blocklist', false ) ) {
		class Blocklist {
			public static function increment( $k, $w ) { return $GLOBALS['__bl']['count'][ $k ] = ( $GLOBALS['__bl']['count'][ $k ] ?? 0 ) + 1; }
			public static function count( $k ) { return $GLOBALS['__bl']['count'][ $k ] ?? 0; }
			public static function reset( $k ) { unset( $GLOBALS['__bl']['count'][ $k ] ); }
			public static function add( $ip, $reason = '', $d = 0, $n = '' ) { $GLOBALS['__bl']['blocked'][ $ip ] = $reason; return true; }
		}
		class Log {
			const INFO = 1; const WARNING = 2;
			public static function add( $type, $msg, $a = array() ) { $GLOBALS['__log'][] = $type . ': ' . $msg; }
		}
	}
}
namespace {
	class DenyEx extends \Exception { public $status; }
	class TestFw extends \FGShield\Firewall {
		public function deny( $status, $text, $retry = 0, $ref = '' ) { $e = new DenyEx(); $e->status = $status; throw $e; }
	}
	function is_404() { return true; }
	function is_user_logged_in() { return false; }
	function is_wp_error( $x ) { return $x instanceof \WP_Error; }
	function username_exists() { return false; }
	function wp_lostpassword_url() { return ''; }
	function esc_url( $u ) { return $u; }
	class WP_Error {
		private $c;
		public function __construct( $c = '', $m = '' ) { $this->c = $c; }
		public function get_error_code() { return $this->c; }
		public function get_error_codes() { return array( $this->c ); }
	}
	$_SERVER['REQUEST_URI'] = '/nicht-da';
}
