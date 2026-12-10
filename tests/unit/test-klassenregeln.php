<?php
// Reine Logik der Regeln je Benutzerart.
require __DIR__ . '/bootstrap.php';

use FGShield\Klassenregeln;
use FGShield\Settings;

$kunde = array( 'logged_in' => true, 'edit_posts' => false, 'manage_woocommerce' => false, 'manage_options' => false );
$admin = array( 'logged_in' => true, 'edit_posts' => true, 'manage_woocommerce' => true, 'manage_options' => true );
$gast  = array( 'logged_in' => false );

check( 'K1' === Klassenregeln::pruefe_backend( $kunde, '/wp-admin/index.php' ), 'Kunde+/wp-admin/index.php = K1' );
check( null === Klassenregeln::pruefe_backend( $kunde, '/wp-admin/admin-ajax.php' ), 'Kunde+admin-ajax.php = frei' );
check( null === Klassenregeln::pruefe_backend( $admin, '/wp-admin/index.php' ), 'Admin immer frei' );
check( null === Klassenregeln::pruefe_rest( $kunde, 'POST', '/wc/store/v1/cart' ), 'Kunde+POST /wc/store/v1/cart = frei' );
check( 'K2' === Klassenregeln::pruefe_rest( $kunde, 'POST', '/wp/v2/posts' ), 'Kunde+POST /wp/v2/posts = K2' );
check( null === Klassenregeln::pruefe_rest( $kunde, 'GET', '/wp/v2/posts' ), 'Kunde+GET = frei' );
check( null === Klassenregeln::pruefe_rest( $gast, 'POST', '/wp/v2/posts' ), 'Gast nicht zuständig' );
check( null === Klassenregeln::pruefe_backend( array(), '/wp-admin/index.php' ), 'Leere Fähigkeiten = nicht angemeldet' );
check( null === Klassenregeln::pruefe_rest( $admin, 'DELETE', '/wp/v2/posts/1' ), 'Admin REST immer frei' );
check( 'K2' === Klassenregeln::pruefe_rest( $kunde, 'POST', '/wc/v3/products' ), 'wc/v3 ist nicht von K2 ausgenommen' );
check( null === Klassenregeln::pruefe_rest( $kunde, 'POST', '/royals/v1/widerruf' ), 'Theme-Route Widerruf frei' );
check( 'K2' === Klassenregeln::pruefe_rest( $kunde, 'POST', '/wp/v2/users/me' ), 'Profil per REST ist K2' );
check( 'K1' === Klassenregeln::pruefe_backend( $kunde, '/var/www/wp-admin/index.php' ), 'Backend per Dateipfad: K1' );
check( null === Klassenregeln::pruefe_backend( $kunde, '/var/www/wp-admin/admin-ajax.php' ), 'admin-ajax frei' );
check( 'learning' === Settings::defaults()['klassen_mode'], 'Lernmodus ist Standard' );
check( 'protect' === Settings::sanitize( array( 'klassen_mode' => 'protect' ) )['klassen_mode'], 'Schutzmodus wird akzeptiert' );
check( 'learning' === Settings::sanitize( array( 'klassen_mode' => 'invalid' ) )['klassen_mode'], 'Ungültiger Modus fällt auf Lernmodus zurück' );
done();
