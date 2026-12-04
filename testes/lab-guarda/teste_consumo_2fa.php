<?php
// No laboratório: docker compose exec -T -u www-data wordpress php -d disable_functions= /usr/local/bin/wp eval-file - < teste_consumo_2fa.php
if ( ! defined( 'WP_CLI' ) || 'Lab Guarda' !== get_option( 'blogname' ) || 'localhost' !== wp_parse_url( home_url(), PHP_URL_HOST ) ) {
    throw new RuntimeException( 'Requer o WordPress descartável do laboratório.' );
}

global $wpdb;
$uid = wp_insert_user( array( 'user_login' => 'fixture-' . wp_generate_uuid4(), 'user_pass' => wp_generate_password( 40 ), 'role' => 'subscriber' ) );
if ( is_wp_error( $uid ) ) {
    throw new RuntimeException( 'Não foi possível criar a conta de teste.' );
}
$verificar = new ReflectionMethod( 'WOSO_Guarda', 'conferir_codigo' );
$hotp = new ReflectionMethod( 'WOSO_Guarda', 'hotp' );
$outra = new wpdb( DB_USER, DB_PASSWORD, DB_NAME, DB_HOST );
$lock = hash( 'sha256', DB_NAME . ':' . $wpdb->usermeta . ':woso-2fa:' . $uid );
$confere = static function ( $cond, $msg ) {
    if ( ! $cond ) {
        throw new RuntimeException( $msg );
    }
    echo "OK      $msg\n";
};
try {
    $segredo = random_bytes( 20 );
    $emergencia = bin2hex( random_bytes( 10 ) );
    WOSO_Guarda::gravar_segredo( $uid, $segredo );
    update_user_meta( $uid, WOSO_Guarda::META_EMERGENCIA, array( password_hash( $emergencia, PASSWORD_DEFAULT ) ) );
    $confere( '1' === (string) $outra->get_var( $outra->prepare( 'SELECT GET_LOCK(%s, 0)', $lock ) ), 'segunda conexão reservou o consumo' );
    $confere( false === $verificar->invoke( null, $uid, $emergencia ), 'consumo ocupado falha fechado' );
    $outra->get_var( $outra->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );
    // Simula falha de persistência pela interface de metadados do WordPress.
    add_filter( 'update_user_metadata', '__return_false' );
    try {
        $otp = $hotp->invoke( null, $segredo, (int) floor( time() / 30 ) );
        $confere( false === $verificar->invoke( null, $uid, $otp ), 'falha de gravação rejeita TOTP' );
        $confere( false === $verificar->invoke( null, $uid, $emergencia ), 'falha de gravação rejeita código de emergência' );
    } finally {
        remove_filter( 'update_user_metadata', '__return_false' );
    }
    $confere( true === $verificar->invoke( null, $uid, $otp ), 'TOTP persistido é aceito' );
    $confere( false === $verificar->invoke( null, $uid, $otp ), 'TOTP consumido é recusado' );
    $confere( true === $verificar->invoke( null, $uid, $emergencia ), 'código de emergência persistido é aceito' );
    $confere( false === $verificar->invoke( null, $uid, $emergencia ), 'código de emergência consumido é recusado' );
} finally {
    $outra->close();
    require_once ABSPATH . 'wp-admin/includes/user.php';
    wp_delete_user( $uid );
}
