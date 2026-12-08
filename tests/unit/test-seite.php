<?php
/**
 * Einheitlicher Seitenkopf und -fuß (wp-plg) und Menüreihenfolge. Läuft ohne WordPress. Aufruf: php tests/unit/test-seite.php
 */
require __DIR__ . '/bootstrap.php';
$q = file_get_contents( dirname( __DIR__, 2 ) . '/includes/class-admin.php' );
check( false !== strpos( $q, '<div class="wrap fgs-wrap wp-plg"><h1>Firewall &amp; Anmeldung ' ), 'Wrapper wp-plg, h1 = Menüname' );
check( false !== strpos( $q, 'wp-plg-status' ) && false !== strpos( $q, '$this->fuss();' ), 'Plakette und Fuß vorhanden' );
check( false !== strpos( $q, "array( \$this, 'page' ), 1 )" ), 'Menüposition 1: vor „Sicherheitslücken“' );
check( is_file( dirname( __DIR__, 2 ) . '/assets/wp-plg.css' ), 'assets/wp-plg.css vorhanden' );
done();
