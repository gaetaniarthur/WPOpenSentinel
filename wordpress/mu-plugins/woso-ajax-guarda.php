<?php
/**
 * Plugin Name: WO OpenSentinel - AJAX
 * Description: Bloqueia actions de admin-ajax.php para visitante não logado, exceto a allowlist. Registra cada bloqueio
 *              (IP, action, nomes dos campos e arquivos enviados, nunca os valores) no log do PHP e em /var/log/woso/ajax-guarda.log.
 * Rollback: apagar este arquivo de wp-content/mu-plugins (e de /srv/woso-config/mu-plugins).
 */
defined('ABSPATH') || exit;

if (!function_exists('woso_ajax_guarda_bloquear')) {
    function woso_ajax_guarda_permitidas() {
        return ['elementor_pro_forms_send_form', 'as_async_request_queue_runner']; // simbatfa-init-otp (2FA do AIOS) pertence ao modo de convivência com o AIOS
    }
    function woso_ajax_guarda_bloquear($camada) {
        $action = isset($_REQUEST['action']) ? substr(preg_replace('/[^A-Za-z0-9_\-\/]/', '?', (string) $_REQUEST['action']), 0, 120) : '-';
        $linha = sprintf('%s woso-ajax-guarda: bloqueado camada=%s ip=%s metodo=%s action=%s campos=%s arquivos=%s ua=%s',
            gmdate('c'), $camada, $_SERVER['REMOTE_ADDR'] ?? '-', $_SERVER['REQUEST_METHOD'] ?? '-', $action,
            substr(implode(',', array_map('strval', array_keys($_POST))), 0, 300),
            substr(implode(',', array_map('strval', array_keys($_FILES))), 0, 200),
            substr(preg_replace('/[^\x20-\x7e]/', '?', $_SERVER['HTTP_USER_AGENT'] ?? '-'), 0, 150));
        error_log($linha);
        @file_put_contents('/var/log/woso/ajax-guarda.log', $linha . "\n", FILE_APPEND | LOCK_EX);
        if (!headers_sent()) { status_header(403); header('Content-Type: application/json; charset=utf-8'); }
        echo '{"success":false}';
        exit;
    }
    // Camada 1: antes de qualquer plugin carregar (sem cookie de login, só a allowlist passa).
    if (defined('DOING_AJAX') && DOING_AJAX) {
        $woso_tem_cookie = false;
        foreach (array_keys($_COOKIE) as $woso_c) { if (strpos($woso_c, 'wordpress_logged_in_') === 0) { $woso_tem_cookie = true; break; } }
        $woso_action = isset($_REQUEST['action']) ? (string) $_REQUEST['action'] : '';
        if (!$woso_tem_cookie && !in_array($woso_action, woso_ajax_guarda_permitidas(), true)) {
            woso_ajax_guarda_bloquear('1');
        }
        // Camada 2: cookie presente mas inválido (forjado). Roda em plugins_loaded, antes de init/wp_loaded/admin_init,
        // onde os plugins tratam requisições (em admin_init um handler preso a init já teria rodado). O pluggable.php já
        // está carregado aqui, então wp_validate_auth_cookie() confere a assinatura e a sessão de verdade.
        add_action('plugins_loaded', function () {
            $a = isset($_REQUEST['action']) ? (string) $_REQUEST['action'] : '';
            if (!in_array($a, woso_ajax_guarda_permitidas(), true) && wp_validate_auth_cookie('', 'logged_in') === false) {
                woso_ajax_guarda_bloquear('2');
            }
        }, PHP_INT_MIN);
        // Camada 3 (reserva): a mesma regra em admin_init, com is_user_logged_in().
        add_action('admin_init', function () {
            $a = isset($_REQUEST['action']) ? (string) $_REQUEST['action'] : '';
            if (!is_user_logged_in() && !in_array($a, woso_ajax_guarda_permitidas(), true)) {
                woso_ajax_guarda_bloquear('3');
            }
        }, PHP_INT_MIN);
    }
}
