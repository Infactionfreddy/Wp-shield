<?php
// Statistik: Zählung je Stunde/Tag und Art, Heatmap, IP-Kürzung, Pfade ohne Suchanteil.
require __DIR__ . '/bootstrap.php';
require_once dirname( __DIR__, 2 ) . '/includes/class-stats.php';
use FGShield\Stats;

$fehler = 0;
function pruefe( $name, $ist, $soll ) {
	global $fehler;
	$ok = $ist === $soll;
	echo ( $ok ? 'OK   ' : 'FEHL ' ) . $name . ( $ok ? '' : ' (ist ' . json_encode( $ist ) . ', soll ' . json_encode( $soll ) . ')' ) . "\n";
	$fehler += $ok ? 0 : 1;
}
$date = function ( $f, $ts ) { return gmdate( $f, $ts ); };
$now  = gmmktime( 12, 30, 0, 12, 10, 2026 ); // Do 10.12.2026 12:30 UTC.
$h    = function ( $t ) { return (int) floor( $t / 3600 ); };
$rows = array(
	array( 'h' => $h( $now ), 'event' => 'waf_learn', 'klasse' => 'gast', 'c' => 3 ),
	array( 'h' => $h( $now ), 'event' => 'waf_block', 'klasse' => 'gast', 'c' => 2 ),
	array( 'h' => $h( $now - 3600 ), 'event' => 'login_failed', 'klasse' => 'gast', 'c' => 4 ),
	array( 'h' => $h( $now - 3600 ), 'event' => 'login_success', 'klasse' => 'admin', 'c' => 1 ),
	array( 'h' => $h( $now - 2 * 3600 ), 'event' => 'rate_limit', 'klasse' => '', 'c' => 5 ),
	array( 'h' => $h( $now - 3 * DAY_IN_SECONDS ), 'event' => 'notfound_flood', 'klasse' => 'kunde', 'c' => 7 ),
	array( 'h' => $h( $now ), 'event' => 'settings_changed', 'klasse' => 'admin', 'c' => 9 ),
);
$d = Stats::aggregate( $rows, $now, 24, $date );
pruefe( '24 Stunden = 24 Felder', count( $d['labels'] ), 24 );
pruefe( 'letztes Feld = aktuelle Stunde', $d['labels'][23], '12:30' );
pruefe( 'WAF in aktueller Stunde', $d['reihe']['waf'][23], 5 );
pruefe( 'Anmeldefehler eine Stunde davor', $d['reihe']['login'][22], 4 );
pruefe( 'Rate-Limit zwei Stunden davor', $d['reihe']['rate'][21], 5 );
pruefe( 'Angriffe gesamt (24 h, ohne 404 von vor 3 Tagen)', $d['kacheln']['angriffe'], 14 );
pruefe( 'würde blocken = Lernmodus-Treffer', $d['kacheln']['wuerde_blocken'], 3 );
$klasse = Stats::aggregate( array( array( 'h' => $h( $now ), 'event' => 'klasse_learn', 'klasse' => 'kunde', 'c' => 2 ) ), $now, 24, $date );
pruefe( 'Benutzerart-Regeln zählen als Angriffe', $klasse['reihe']['waf'][23], 2 );
pruefe( 'Benutzerart-Regeln zählen als würde blocken', $klasse['kacheln']['wuerde_blocken'], 2 );
pruefe( 'Anmeldungen ok', $d['kacheln']['login_ok'], 1 );
pruefe( 'falsche Anmeldungen', $d['kacheln']['login_falsch'], 4 );
pruefe( 'Art Gast', $d['art']['gast'], 9 );
pruefe( 'Art leer = unbekannt', $d['art']['unbekannt'], 5 );
pruefe( 'sonstige Ereignisse zählen nicht als Angriff', array_sum( array_map( 'array_sum', $d['reihe'] ) ), 14 );
$w = Stats::aggregate( $rows, $now, 168, $date );
pruefe( '7 Tage = 7 Felder', count( $w['labels'] ), 7 );
pruefe( 'Wochentag-Beschriftung heute', $w['labels'][6], 'Thu' );
pruefe( '404-Flut vor 3 Tagen im 7-Tage-Feld', $w['reihe']['notfound'][3], 7 );
$m = Stats::aggregate( $rows, $now, 720, $date );
pruefe( '30 Tage = 30 Felder', count( $m['labels'] ), 30 );
pruefe( 'Heatmap Donnerstag 12 Uhr (WAF 5)', $m['heatmap'][3][12], 5 );
pruefe( 'Heatmap Donnerstag 11 Uhr (Login 4)', $m['heatmap'][3][11], 4 );
pruefe( 'Heatmap hat 7 mal 24 Felder', array( count( $m['heatmap'] ), count( $m['heatmap'][0] ) ), array( 7, 24 ) );
pruefe( 'leere Daten: alles null', Stats::aggregate( array(), $now, 24, $date )['kacheln'], array( 'angriffe' => 0, 'wuerde_blocken' => 0, 'login_ok' => 0, 'login_falsch' => 0 ) );
pruefe( 'IPv4 gekürzt', Stats::mask_ip( '203.0.113.77' ), '203.0.113.x' );
pruefe( 'IPv6 gekürzt', Stats::mask_ip( '2001:db8:abcd:1::5' ), '2001:db8:abcd::x' );
pruefe( 'ungültige IP leer', Stats::mask_ip( 'abc' ), '' );
$p = Stats::merge_pfade( array( array( 'uri' => '/?s=union+select+a', 'c' => 2 ), array( 'uri' => '/?s=union+select+b', 'c' => 3 ), array( 'uri' => '/wp-login.php', 'c' => 4 ) ) );
pruefe( 'Pfade ohne Suchanteil zusammengefasst', $p, array( array( 'pfad' => '/', 'treffer' => 5 ), array( 'pfad' => '/wp-login.php', 'treffer' => 4 ) ) );
$g = Stats::gesperrt( array( array( 'reason' => 'waf', 'expires' => 99 ), array( 'reason' => 'waf', 'expires' => 5 ), array( 'reason' => 'manual', 'expires' => 0 ) ) );
pruefe( 'Sperren nach Grund gezählt', $g, array( 'gesamt' => 3, 'dauerhaft' => 1, 'gruende' => array( 'waf' => 2, 'manual' => 1 ) ) );
exit( $fehler ? 1 : 0 );
