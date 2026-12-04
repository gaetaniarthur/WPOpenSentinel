<?php
/**
 * Plugin Name: WO OpenSentinel - registro de saída
 * Description: Observação passiva: registra cada requisição da API HTTP do WordPress (host, método, resultado e o plugin ou tema de origem). Só registra; nunca altera nem bloqueia.
 * Version: 1.0.0
 *
 * Backlog 040 (F2): estudo de 2 a 4 semanas, atravessando a virada, de quais destinos externos cada plugin acessa.
 *   - hook http_api_debug (dispara depois de cada requisição da API HTTP, inclusive as recusadas pelo
 *     WP_HTTP_BLOCK_EXTERNAL); não altera a requisição nem a resposta;
 *   - registra só: horário UTC, método, HOST (sem caminho e sem query string, que podem ter licença ou token), porta
 *     quando não é a padrão, código HTTP ou código do erro e a origem pelo backtrace: "plugin:<slug>", "tema:<slug>",
 *     "mu:<arquivo>" ou "core";
 *   - arquivo FORA do webroot: /var/log/woso/saida/app.log (volume woso-logs do app; o host lê e gira, 45 dias); sem
 *     a pasta, não registra nada; permissões 0640;
 *   - nunca gera erro fatal: qualquer falha é ignorada.
 */

defined('ABSPATH') || exit;

final class WOSO_Saida_Registro
{
    const ARQUIVO = '/var/log/woso/saida/app.log';

    public static function iniciar()
    {
        add_action('http_api_debug', [__CLASS__, 'registrar'], PHP_INT_MAX, 5);
    }

    public static function registrar($resposta, $contexto, $classe = null, $args = [], $url = '')
    {
        try {
            if ($contexto !== 'response' || !is_string($url) || $url === '') {
                return;
            }
            $dir = dirname(self::ARQUIVO);
            if (!is_dir($dir) || !is_writable($dir)) {
                return;
            }
            $p = parse_url($url);
            $host = strtolower((string)($p['host'] ?? ''));
            if ($host === '' || preg_match('/[^a-z0-9.\-:\[\]]/', $host)) {
                return;
            }
            $esquema = strtolower((string)($p['scheme'] ?? ''));
            $porta = isset($p['port']) ? (int)$p['port'] : 0;
            if (($esquema === 'https' && $porta === 443) || ($esquema === 'http' && $porta === 80)) {
                $porta = 0;
            }
            if (is_wp_error($resposta)) {
                $resultado = 'erro:' . preg_replace('/[^a-z0-9_\-]/i', '', (string)$resposta->get_error_code());
            } else {
                $resultado = (string)(int)wp_remote_retrieve_response_code($resposta);
            }
            $metodo = strtoupper(preg_replace('/[^A-Za-z]/', '', (string)($args['method'] ?? 'GET')));
            $linha = [
                't' => gmdate('Y-m-d\TH:i:s\Z'),
                'm' => $metodo !== '' ? $metodo : 'GET',
                'h' => $host,
                'p' => $porta,
                's' => $esquema,
                'r' => $resultado,
                'o' => self::origem(),
            ];
            $json = json_encode($linha, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            if (!is_string($json)) {
                return;
            }
            $novo = !file_exists(self::ARQUIVO);
            if (@file_put_contents(self::ARQUIVO, $json . "\n", FILE_APPEND | LOCK_EX) !== false && $novo) {
                @chmod(self::ARQUIVO, 0640);
            }
        } catch (\Throwable $e) {
            return;
        }
    }

    /** Plugin, tema ou mu-plugin mais próximo na pilha (o que chamou a API HTTP); "core" se nenhum. */
    public static function origem()
    {
        $plugins = wp_normalize_path(WP_PLUGIN_DIR) . '/';
        $mu = wp_normalize_path(WPMU_PLUGIN_DIR) . '/';
        $temas = wp_normalize_path(get_theme_root()) . '/';
        foreach (debug_backtrace(DEBUG_BACKTRACE_IGNORE_ARGS, 40) as $f) {
            $arq = isset($f['file']) ? wp_normalize_path($f['file']) : '';
            if ($arq === '' || $arq === wp_normalize_path(__FILE__)) {
                continue;
            }
            if (strpos($arq, $plugins) === 0) {
                return 'plugin:' . strtok(substr($arq, strlen($plugins)), '/');
            }
            if (strpos($arq, $mu) === 0) {
                return 'mu:' . basename($arq, '.php');
            }
            if (strpos($arq, $temas) === 0) {
                return 'tema:' . strtok(substr($arq, strlen($temas)), '/');
            }
        }
        return 'core';
    }
}

WOSO_Saida_Registro::iniciar();
