<?php
/**
 * Plugin Name: WP OpenSentinel
 * Description: Segurança própria do site (substituto do AIOS; docs/manual.md, fase 3). Login: Turnstile, isca
 *   (honeypot), mensagem genérica, nomes proibidos, 2FA TOTP com códigos de emergência, sessão de 4 h. Enumeração de
 *   usuários, meta generator, application passwords e XML-RPC. Eventos de login e de auditoria em
 *   /var/log/woso/guarda.log, lidos pelo banidor do host. O que pesa (bloqueios, portão do login, vigia de arquivos e
 *   do banco) fica fora do PHP: nginx e host.
 * Version: 1.0.0
 *
 * Convivência com o AIOS (até a fase 5): enquanto o AIOS estiver ativo, o Turnstile, o 2FA e o sufixo dos salts dele
 * continuam valendo e os daqui ficam desligados (dois captchas ou dois 2FA quebrariam o login). Todo o resto vale já.
 * Quando o AIOS sai, estes assumem sozinhos.
 *
 * Desempenho: no visitante anônimo só registra filtros (sem banco, disco ou rede). O trabalho fica nas telas de login
 * e de perfil e nos ganchos de auditoria, que rodam em ações raras.
 */

defined('ABSPATH') || exit;

final class WOSO_Guarda {

	const VERSAO          = '1.0.0';
	const LOG             = '/var/log/woso/guarda.log';
	const META_TOTP       = 'woso_guarda_totp';          // segredo TOTP cifrado (sodium secretbox)
	const META_PENDENTE   = 'woso_guarda_totp_pendente'; // segredo em configuração, até o primeiro código certo
	const META_PASSO      = 'woso_guarda_totp_passo';    // último passo de 30 s aceito (antirreplay)
	const META_EMERGENCIA = 'woso_guarda_emergencia';    // hashes dos códigos de emergência (uso único)
	const SESSAO_S        = 4 * HOUR_IN_SECONDS;         // o "logout forçado em 240 min" do AIOS (padrão)
	const OPCOES          = 'woso_guarda_opcoes';        // painel: nomes proibidos extras e duração da sessão
	const CAMPO_ISCA      = 'woso_site_url';             // campo escondido: robô preenche, gente não vê
	const CAMPO_CODIGO    = 'woso_codigo_2fa';
	const NOMES_PROIBIDOS = array( 'admin', 'administrator', 'administrador', 'root', 'site-admin', 'site admin' );
	const N_EMERGENCIA    = 8;
	const META_PENDENTE_CADASTRO = 'woso_guarda_pendente';   // cadastro esperando aprovação manual

	/**
	 * Opções do site que o painel controla (painel 2.0). O padrão de cada uma é o comportamento de antes do painel: nada
	 * muda sem alguém mexer. 0/1 = desligado/ligado. Quem apertou ou afrouxou fica na auditoria; afrouxar avisa os dois
	 * destinatários de alerta (o banidor do servidor lê o evento config_alterada com afrouxa=1).
	 */
	const PADROES = array(
		'ts_login'          => 1,  // Turnstile (captcha da Cloudflare) no login
		'ts_senha'          => 1,  // ... no "esqueci a senha"
		'ts_cadastro'       => 0,  // ... no cadastro (o cadastro está fechado no site)
		'ts_comentarios'    => 0,  // ... nos comentários (carrega o script só em posts com comentário aberto)
		'isca_login'        => 1,  // campo isca (honeypot): quem preenche é bloqueado na hora
		'isca_senha'        => 1,
		'isca_cadastro'     => 1,
		'isca_comentarios'  => 0,
		'msg_generica'      => 1,  // erro de login genérico (não diz se o usuário existe)
		'inexistente_na_hora' => 1, // login com usuário que não existe bloqueia o IP na hora
		'gerador'           => 1,  // tira a versão do WordPress do HTML (meta generator)
		'app_senhas_off'    => 1,  // desliga as senhas de aplicativo
		'rest_anonimo'      => 0,  // REST só para logados, menos os namespaces liberados
		'rest_liberados'    => array( 'oembed', 'woso-guarda' ),
		'feeds_off'         => 0,  // desliga RSS/Atom (manda para a página inicial)
		'copia_off'         => 0,  // proteção contra cópia (botão direito, seleção) para visitantes
		'manutencao'        => 0,  // modo manutenção: 503 para quem não é da equipe
		'manutencao_msg'    => '',
		'senha_min'         => 0,  // senha mínima (0 = regra do WordPress; 8 a 64)
		'aprovacao_manual'  => 0,  // cadastro novo só entra depois de aprovado no painel
		'spam_limite'       => 0,  // IP com N comentários de spam é bloqueado 24 h (0 = desligado)
		'spam_lixeira_dias' => 0,  // apaga spam mais velho que N dias (0 = nunca)
		'sessao_horas'      => 4,
		'nomes_extras'      => array(),
	);
	private static $cache_opcoes = null;

	private static $segredos = null;
	private static $erro_login = null;

	public static function iniciar() {
		// Sempre (custo de registrar filtro): endurecimento geral. As opções vêm do cache de opções (autoload).
		if ( self::opcao( 'gerador' ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
		}
		if ( self::opcao( 'app_senhas_off' ) ) {
			add_filter( 'wp_is_application_passwords_available', '__return_false' );
		}
		if ( self::opcao( 'rest_anonimo' ) ) {
			add_filter( 'rest_authentication_errors', array( __CLASS__, 'rest_anonimo' ), 99 );
		}
		if ( self::opcao( 'feeds_off' ) ) {
			foreach ( array( 'do_feed', 'do_feed_rdf', 'do_feed_rss', 'do_feed_rss2', 'do_feed_atom', 'do_feed_rss2_comments', 'do_feed_atom_comments' ) as $f ) {
				add_action( $f, array( __CLASS__, 'sem_feed' ), 1 );
			}
			remove_action( 'wp_head', 'feed_links', 2 );
			remove_action( 'wp_head', 'feed_links_extra', 3 );
		}
		if ( self::opcao( 'copia_off' ) ) {
			add_action( 'wp_footer', array( __CLASS__, 'script_copia' ), 99 );
		}
		if ( self::opcao( 'manutencao' ) ) {
			add_action( 'template_redirect', array( __CLASS__, 'manutencao' ), 0 );
		}
		if ( self::opcao( 'senha_min' ) ) {
			add_action( 'user_profile_update_errors', array( __CLASS__, 'senha_no_perfil' ), 10, 3 );
			add_action( 'validate_password_reset', array( __CLASS__, 'senha_na_redefinicao' ), 10, 2 );
		}
		if ( self::opcao( 'isca_comentarios' ) || self::opcao( 'ts_comentarios' ) ) {
			add_action( 'comment_form_after_fields', array( __CLASS__, 'campos_comentario' ) );
			add_filter( 'preprocess_comment', array( __CLASS__, 'validar_comentario' ), 1 );
			add_action( 'wp_enqueue_scripts', array( __CLASS__, 'scripts_comentario' ) );
		}
		if ( self::opcao( 'spam_limite' ) ) {
			add_action( 'spammed_comment', array( __CLASS__, 'comentario_spam' ) );
			add_action( 'comment_post', array( __CLASS__, 'comentario_novo' ), 10, 2 );
		}
		add_action( 'woso_guarda_spam_lixeira', array( __CLASS__, 'spam_lixeira' ) );
		if ( self::opcao( 'aprovacao_manual' ) ) {
			add_action( 'user_register', array( __CLASS__, 'cadastro_pendente' ), 20 );
		}
		add_filter( 'xmlrpc_enabled', '__return_false' );
		add_filter( 'xmlrpc_methods', array( __CLASS__, 'xmlrpc_metodos' ) );
		add_filter( 'wp_headers', array( __CLASS__, 'tirar_pingback' ) );
		add_filter( 'auth_cookie_expiration', array( __CLASS__, 'expiracao_sessao' ), 99 );
		add_filter( 'rest_endpoints', array( __CLASS__, 'rest_sem_usuarios' ) );
		add_filter( 'oembed_response_data', array( __CLASS__, 'oembed_sem_autor' ), 99 );
		add_filter( 'wp_sitemaps_add_provider', array( __CLASS__, 'sitemap_sem_usuarios' ), 10, 2 );
		add_action( 'template_redirect', array( __CLASS__, 'bloquear_author' ), 1 );
		add_filter( 'salt', array( __CLASS__, 'sufixo_salt' ), 99, 2 );
		add_filter( 'pre_http_request', array( __CLASS__, 'filtro_saida' ), 1, 3 );
		add_filter( 'determine_current_user', array( __CLASS__, 'sem_papel_anonimo' ), 99 );

		// Login (wp-login.php, endereço secreto e formulários que chamam wp_signon).
		add_action( 'login_form', array( __CLASS__, 'campos_login' ) );
		add_action( 'lostpassword_form', array( __CLASS__, 'campos_senha_perdida' ) );
		add_action( 'register_form', array( __CLASS__, 'campos_cadastro' ) );
		add_action( 'login_enqueue_scripts', array( __CLASS__, 'scripts_login' ) );
		add_action( 'login_form_woso_2fa', array( __CLASS__, 'tela_2fa' ) );
		add_filter( 'login_message', array( __CLASS__, 'mensagem_login' ) );
		add_filter( 'authenticate', array( __CLASS__, 'portao_autenticacao' ), 99, 3 );
		add_action( 'lostpassword_post', array( __CLASS__, 'validar_senha_perdida' ) );
		add_filter( 'registration_errors', array( __CLASS__, 'validar_cadastro' ) );
		add_action( 'wp_login_failed', array( __CLASS__, 'registrar_falha' ), 10, 2 );
		add_filter( 'login_errors', array( __CLASS__, 'mensagem_generica' ), 99 );
		add_action( 'wp_login', array( __CLASS__, 'registrar_login' ), 10, 2 );

		// Auditoria (substitui o log de auditoria do AIOS; o vigia do host confere o banco de forma independente).
		add_action( 'wp_logout', array( __CLASS__, 'aud_logout' ) );
		add_action( 'activated_plugin', array( __CLASS__, 'aud_plugin_ativado' ) );
		add_action( 'deactivated_plugin', array( __CLASS__, 'aud_plugin_desativado' ) );
		add_action( 'upgrader_process_complete', array( __CLASS__, 'aud_atualizacao' ), 10, 2 );
		add_action( 'switch_theme', array( __CLASS__, 'aud_tema' ) );
		add_action( 'user_register', array( __CLASS__, 'aud_usuario_criado' ) );
		add_action( 'set_user_role', array( __CLASS__, 'aud_papel' ), 10, 3 );
		add_action( 'delete_user', array( __CLASS__, 'aud_usuario_apagado' ) );
		add_action( 'profile_update', array( __CLASS__, 'aud_perfil' ), 10, 2 );
		add_action( 'after_password_reset', array( __CLASS__, 'aud_senha_redefinida' ) );

		// 2FA no perfil (o próprio usuário configura; quem pode editar usuários pode só desligar o de outro).
		add_action( 'show_user_profile', array( __CLASS__, 'perfil_2fa' ) );
		add_action( 'edit_user_profile', array( __CLASS__, 'perfil_2fa' ) );
		add_action( 'admin_post_woso_guarda_2fa', array( __CLASS__, 'acao_2fa' ) );
		add_action( 'admin_menu', array( __CLASS__, 'menu_2fa' ) );
		add_action( 'admin_notices', array( __CLASS__, 'aviso_admin_sem_2fa' ) );

		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			WP_CLI::add_command( 'woso-guarda', 'WOSO_Guarda_CLI' );
		}
	}

	// ------------------------------------------------------------------ convivência com o AIOS

	public static function aios_ativo() {
		return class_exists( 'AIO_WP_Security', false );
	}

	private static function aios_opcao( $chave ) {
		global $aio_wp_security;
		if ( ! self::aios_ativo() || ! is_object( $aio_wp_security ) || ! isset( $aio_wp_security->configs ) ) {
			return '';
		}
		return (string) $aio_wp_security->configs->get_value( $chave );
	}

	private static function turnstile_ativo() {
		if ( self::aios_ativo() ) {       // o login (captcha incluído) é do AIOS enquanto ele estiver ativo
			return false;
		}
		return '' !== self::env( 'WOSO_TURNSTILE_SITE_KEY' ) && '' !== self::env( 'WOSO_TURNSTILE_SECRET' );
	}

	private static function dois_fatores_ativo() {
		return ! self::aios_ativo();     // o Simba TFA do AIOS vale enquanto o AIOS estiver ativo
	}

	private static function env( $nome ) {
		$v = getenv( $nome );
		return is_string( $v ) ? trim( $v ) : '';
	}

	// ------------------------------------------------------------------ endurecimento geral

	public static function xmlrpc_metodos( $m ) {
		unset( $m['pingback.ping'], $m['pingback.extensions.getPingbacks'], $m['system.multicall'] );
		return $m;
	}

	public static function tirar_pingback( $h ) {
		unset( $h['X-Pingback'] );
		return $h;
	}

	public static function expiracao_sessao() {
		return self::sessao_horas() * HOUR_IN_SECONDS;
	}

	/** Opções gravadas (cru). Use opcao() para ler com padrão e validação. */
	public static function opcoes() {
		$o = get_option( self::OPCOES, array() );
		return is_array( $o ) ? $o : array();
	}

	/** Valor de uma opção do painel: o gravado, se válido; senão o padrão. */
	public static function opcao( $k ) {
		if ( null === self::$cache_opcoes ) {
			$gravado = self::opcoes();
			$o       = array();
			foreach ( self::PADROES as $chave => $padrao ) {
				$v            = array_key_exists( $chave, $gravado ) ? self::validar_opcao( $chave, $gravado[ $chave ] ) : null;
				$o[ $chave ] = null === $v ? $padrao : $v;
			}
			self::$cache_opcoes = $o;
		}
		return array_key_exists( $k, self::$cache_opcoes ) ? self::$cache_opcoes[ $k ] : null;
	}

	/** Valida e normaliza um valor; null = inválido (o painel recusa e nada muda). */
	public static function validar_opcao( $k, $v ) {
		if ( ! array_key_exists( $k, self::PADROES ) ) {
			return null;
		}
		$int = function ( $x, $zero_ok, $min, $max ) {
			if ( is_bool( $x ) || ! is_numeric( $x ) || (int) $x != $x ) { // phpcs:ignore -- aceita "6" e 6, não 6.5
				return null;
			}
			$x = (int) $x;
			return ( ( $zero_ok && 0 === $x ) || ( $x >= $min && $x <= $max ) ) ? $x : null;
		};
		switch ( $k ) {
			case 'sessao_horas':
				return $int( $v, false, 1, 12 );
			case 'senha_min':
				return $int( $v, true, 8, 64 );
			case 'spam_limite':
				return $int( $v, true, 1, 50 );
			case 'spam_lixeira_dias':
				return $int( $v, true, 1, 365 );
			case 'manutencao_msg':
				return is_scalar( $v ) ? substr( sanitize_textarea_field( (string) $v ), 0, 500 ) : null;
			case 'nomes_extras':
				if ( ! is_array( $v ) ) {
					return null;
				}
				$r = array();
				foreach ( $v as $n ) {
					$n = is_scalar( $n ) ? strtolower( trim( sanitize_user( (string) $n, false ) ) ) : '';
					if ( '' !== $n && strlen( $n ) <= 60 && ! in_array( $n, $r, true ) ) {
						$r[] = $n;
					}
				}
				return array_slice( $r, 0, 50 );
			case 'rest_liberados':
				if ( ! is_array( $v ) ) {
					return null;
				}
				$r = array();
				foreach ( $v as $n ) {
					$n = is_scalar( $n ) ? strtolower( trim( (string) $n ) ) : '';
					if ( preg_match( '/^[a-z0-9][a-z0-9._-]{1,39}$/', $n ) && ! in_array( $n, $r, true ) ) {
						$r[] = $n;
					}
				}
				return array_slice( $r, 0, 30 );
		}
		if ( is_bool( $v ) ) {
			return $v ? 1 : 0;
		}
		return ( 0 === $v || 1 === $v || '0' === $v || '1' === $v ) ? (int) $v : null;
	}

	/** A mudança deixa o site menos protegido? (aviso para os dois destinatários). */
	public static function afrouxa( $k, $de, $para ) {
		switch ( $k ) {
			case 'sessao_horas':
				return $para > $de;
			case 'senha_min':
			case 'spam_limite':
				return $de > 0 && ( 0 === $para || ( 'senha_min' === $k ? $para < $de : $para > $de ) );
			case 'nomes_extras':
				return (bool) array_diff( (array) $de, (array) $para );
			case 'rest_liberados':
				return (bool) array_diff( (array) $para, (array) $de );
			case 'manutencao':
			case 'manutencao_msg':
			case 'spam_lixeira_dias':
				return false;
		}
		return 1 === $de && 0 === $para;
	}

	/**
	 * Grava opções já validadas (chave => valor), com um evento de auditoria por mudança. Devolve as chaves mudadas.
	 * Autoload: as opções entram no cache de opções do WordPress (sem consulta a mais por página).
	 */
	public static function salvar_opcoes( array $novas, $uid ) {
		$gravado = self::opcoes();
		$mudou   = array();
		foreach ( $novas as $k => $v ) {
			$de = self::opcao( $k );
			if ( $de === $v ) {
				continue;
			}
			$gravado[ $k ] = $v;
			$mudou[]       = $k;
			$curto         = function ( $x ) {
				return is_array( $x ) ? implode( ',', $x ) : $x;
			};
			self::evento( 'config_alterada', array(
				'uid'     => (int) $uid,
				'campo'   => $k,
				'de'      => is_array( $de ) ? count( $de ) . ' itens' : ( is_string( $de ) ? substr( $de, 0, 40 ) : $de ),
				'para'    => is_array( $v ) ? substr( (string) $curto( $v ), 0, 120 ) : ( is_string( $v ) ? substr( $v, 0, 40 ) : $v ),
				'afrouxa' => self::afrouxa( $k, $de, $v ) ? 1 : 0,
			) );
		}
		if ( $mudou ) {
			update_option( self::OPCOES, $gravado, true );
			self::$cache_opcoes = null;
			if ( in_array( 'spam_lixeira_dias', $mudou, true ) ) {
				wp_clear_scheduled_hook( 'woso_guarda_spam_lixeira' );
				if ( self::opcao( 'spam_lixeira_dias' ) > 0 ) {
					wp_schedule_event( time() + 300, 'daily', 'woso_guarda_spam_lixeira' );
				}
			}
		}
		return $mudou;
	}

	public static function sessao_horas() {
		return (int) self::opcao( 'sessao_horas' );
	}

	public static function nomes_proibidos() {
		return array_values( array_unique( array_merge( self::NOMES_PROIBIDOS, (array) self::opcao( 'nomes_extras' ) ) ) );
	}

	// ------------------------------------------------------------------ opções do painel 2.0 (comportamento)

	/** REST só para logados; os namespaces liberados (oEmbed, coletor de CSP...) seguem abertos. */
	public static function rest_anonimo( $erro ) {
		if ( ! empty( $erro ) || is_user_logged_in() ) {
			return $erro;
		}
		$rota = ( isset( $GLOBALS['wp'] ) && isset( $GLOBALS['wp']->query_vars['rest_route'] ) ) ? (string) $GLOBALS['wp']->query_vars['rest_route'] : '';
		$ns   = strtolower( (string) strtok( ltrim( $rota, '/' ), '/' ) );
		if ( '' !== $ns && in_array( $ns, (array) self::opcao( 'rest_liberados' ), true ) ) {
			return $erro;
		}
		return new WP_Error( 'rest_login_required', 'Acesso restrito.', array( 'status' => 401 ) );
	}

	public static function sem_feed() {
		wp_safe_redirect( home_url( '/' ), 301 );
		exit;
	}

	public static function script_copia() {
		if ( is_user_logged_in() ) {
			return;
		}
		echo "<script>(function(){function c(e){var t=e.target;t=t&&t.nodeType===3?t.parentElement:t;return t&&t.closest&&t.closest('input,textarea,select,[contenteditable]');}"
			. "['contextmenu','copy','cut','selectstart','dragstart'].forEach(function(n){document.addEventListener(n,function(e){if(!c(e))e.preventDefault();});});})();</script>\n";
	}

	/** Modo manutenção: 503 com Retry-After (o certo para SEO: o Google volta depois). Equipe e robots.txt passam. */
	public static function manutencao() {
		if ( ( is_user_logged_in() && current_user_can( 'edit_posts' ) ) || is_robots() ) {
			return;
		}
		$msg = (string) self::opcao( 'manutencao_msg' );
		status_header( 503 );
		header( 'Retry-After: 3600' );
		nocache_headers();
		header( 'Content-Type: text/html; charset=utf-8' );
		echo '<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">'
			. '<title>' . esc_html( get_bloginfo( 'name' ) ) . ' - em manutenção</title><style>body{font-family:system-ui,sans-serif;background:#f4f6f8;color:#1d2327;display:grid;place-items:center;min-height:100vh;margin:0}'
			. 'main{max-width:520px;padding:32px;text-align:center}h1{font-size:24px}</style></head><body><main><h1>' . esc_html( get_bloginfo( 'name' ) ) . '</h1><p>'
			. esc_html( '' !== $msg ? $msg : 'Estamos fazendo uma manutenção rápida. Volte em alguns minutos.' ) . '</p></main></body></html>';
		exit;
	}

	private static function senha_fraca( $senha, $login ) {
		$min = (int) self::opcao( 'senha_min' );
		if ( strlen( $senha ) < $min ) {
			return sprintf( 'A senha precisa ter pelo menos %d caracteres.', $min );
		}
		if ( '' !== $login && false !== stripos( $senha, $login ) ) {
			return 'A senha não pode conter o nome de usuário.';
		}
		if ( count( array_unique( str_split( $senha ) ) ) < 5 ) {
			return 'A senha repete caracteres demais.';
		}
		return '';
	}

	public static function senha_no_perfil( $erros, $atualizar, $usuario ) {
		$senha = isset( $_POST['pass1'] ) ? (string) wp_unslash( $_POST['pass1'] ) : ''; // phpcs:ignore -- nonce do núcleo
		if ( '' === $senha ) {
			return;
		}
		$m = self::senha_fraca( $senha, isset( $usuario->user_login ) ? (string) $usuario->user_login : '' );
		if ( $m ) {
			$erros->add( 'woso_senha', '<strong>Erro:</strong> ' . esc_html( $m ) );
		}
	}

	public static function senha_na_redefinicao( $erros, $usuario ) {
		$senha = isset( $_POST['pass1'] ) ? (string) wp_unslash( $_POST['pass1'] ) : ''; // phpcs:ignore -- chave de redefinição do núcleo
		if ( '' === $senha || ! ( $usuario instanceof WP_User ) ) {
			return;
		}
		$m = self::senha_fraca( $senha, (string) $usuario->user_login );
		if ( $m ) {
			$erros->add( 'woso_senha', esc_html( $m ) );
		}
	}

	public static function campos_comentario() {
		if ( self::opcao( 'isca_comentarios' ) ) {
			self::campo_isca();
		}
		if ( self::opcao( 'ts_comentarios' ) ) {
			self::widget_turnstile();
		}
	}

	public static function scripts_comentario() {
		if ( self::opcao( 'ts_comentarios' ) && self::turnstile_ativo() && is_singular() && comments_open() && ! is_user_logged_in() ) {
			wp_enqueue_script( 'woso-turnstile', 'https://challenges.cloudflare.com/turnstile/v0/api.js', array(), null, array( 'strategy' => 'async', 'in_footer' => true ) ); // phpcs:ignore
		}
	}

	public static function validar_comentario( $c ) {
		$tipo = isset( $c['comment_type'] ) ? (string) $c['comment_type'] : '';
		if ( is_user_logged_in() || ! in_array( $tipo, array( '', 'comment' ), true ) ) {
			return $c;
		}
		if ( self::opcao( 'isca_comentarios' ) && self::isca_preenchida() ) {
			self::evento( 'login_falha', array( 'motivo' => 'isca', 'tela' => 'comentario' ) );
			wp_die( 'Comentário recusado.', 'Comentário recusado', array( 'response' => 403 ) );
		}
		if ( self::opcao( 'ts_comentarios' ) && self::turnstile_ativo() && false === self::turnstile_ok() ) {
			wp_die( 'Confirme que você não é um robô e tente de novo.', 'Comentário recusado', array( 'response' => 403, 'back_link' => true ) );
		}
		return $c;
	}

	public static function comentario_novo( $id, $aprovado ) {
		if ( 'spam' === $aprovado ) {
			self::comentario_spam( $id );
		}
	}

	/** Comentário marcado como spam: se o IP de quem comentou passou do limite, o servidor bloqueia por 24 h. */
	public static function comentario_spam( $id ) {
		global $wpdb;
		$limite = (int) self::opcao( 'spam_limite' );
		$c      = get_comment( $id );
		$ip     = $c ? (string) $c->comment_author_IP : '';
		if ( $limite < 1 || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return;
		}
		$n = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->comments} WHERE comment_author_IP = %s AND comment_approved = 'spam'", $ip ) ); // phpcs:ignore
		if ( $n >= $limite ) {
			self::evento( 'spam_limite', array( 'alvo' => $ip, 'n' => $n ) );
		}
	}

	/** Apaga (de vez) spam mais velho que o prazo do painel; 500 por rodada diária. */
	public static function spam_lixeira() {
		global $wpdb;
		$dias = (int) self::opcao( 'spam_lixeira_dias' );
		if ( $dias < 1 ) {
			return;
		}
		$ids = $wpdb->get_col( $wpdb->prepare( "SELECT comment_ID FROM {$wpdb->comments} WHERE comment_approved = 'spam' AND comment_date_gmt < %s LIMIT 500", gmdate( 'Y-m-d H:i:s', time() - $dias * DAY_IN_SECONDS ) ) ); // phpcs:ignore
		foreach ( $ids as $id ) {
			wp_delete_comment( (int) $id, true );
		}
		if ( $ids ) {
			self::evento( 'spam_apagado', array( 'n' => count( $ids ) ) );
		}
	}

	/** Cadastro feito pelo próprio visitante fica pendente (quem cria pelo admin não passa por aqui). */
	public static function cadastro_pendente( $uid ) {
		if ( is_admin() && current_user_can( 'create_users' ) ) {
			return;
		}
		update_user_meta( (int) $uid, self::META_PENDENTE_CADASTRO, time() );
		self::evento( 'cadastro_pendente', array( 'uid' => (int) $uid ) );
	}

	/**
	 * Confirmação de identidade para o painel: código 2FA do WP OpenSentinel (mesmo antirreplay do login). Depois de um
	 * código certo, a sessão atual fica liberada por 10 min (não pede código a cada clique).
	 */
	private static function chave_sudo( $user_id ) {
		return 'woso_guarda_sudo_' . (int) $user_id . '_' . substr( hash( 'sha256', (string) wp_get_session_token() ), 0, 20 );
	}

	/** Até quando a edição do painel está liberada nesta sessão (0 = travada). */
	public static function confirmada_ate( $user_id ) {
		$ate = (int) get_transient( self::chave_sudo( $user_id ) );
		return $ate > time() ? $ate : 0;
	}

	public static function encerrar_confirmacao( $user_id ) {
		delete_transient( self::chave_sudo( $user_id ) );
	}

	public static function turnstile_configurado() {
		return '' !== self::env( 'WOSO_TURNSTILE_SITE_KEY' ) && '' !== self::env( 'WOSO_TURNSTILE_SECRET' );
	}

	public static function confirmar_identidade( $user_id, $codigo ) {
		$chave = self::chave_sudo( $user_id );
		if ( (int) get_transient( $chave ) > time() ) {
			return true;
		}
		if ( '' === trim( (string) $codigo ) || ! self::tem_2fa( $user_id ) || ! self::conferir_codigo( $user_id, $codigo ) ) {
			return false;
		}
		set_transient( $chave, time() + 600, 600 );
		return true;
	}

	public static function identidade_confirmada( $user_id ) {
		return self::confirmada_ate( $user_id ) > 0;
	}

	public static function rest_sem_usuarios( $rotas ) {
		if ( is_user_logged_in() ) {
			return $rotas;
		}
		foreach ( array_keys( $rotas ) as $r ) {
			if ( 0 === strpos( $r, '/wp/v2/users' ) ) {
				unset( $rotas[ $r ] );
			}
		}
		return $rotas;
	}

	public static function oembed_sem_autor( $d ) {
		if ( is_array( $d ) ) {
			unset( $d['author_name'], $d['author_url'] );
		}
		return $d;
	}

	public static function sitemap_sem_usuarios( $provedor, $nome ) {
		return 'users' === $nome ? false : $provedor;
	}

	public static function bloquear_author() {
		if ( is_user_logged_in() || ( ! isset( $_GET['author'] ) && ! isset( $_GET['author_name'] ) ) ) { // phpcs:ignore
			return;
		}
		global $wp_query;
		remove_action( 'template_redirect', 'redirect_canonical' );
		$wp_query->set_404();
		status_header( 404 );
		nocache_headers();
	}

	/**
	 * Usuário sem nenhum papel não conta como logado
	 * em lugar nenhum: nem no admin, nem no AJAX, nem na REST. Plugins costumam liberar ações para "qualquer logado".
	 */
	public static function sem_papel_anonimo( $user_id ) {
		if ( ! $user_id ) {
			return $user_id;
		}
		$u = get_userdata( (int) $user_id );
		return ( $u && empty( $u->roles ) ) ? 0 : $user_id;
	}

	/**
	 * Lista de destinos por origem (backlog 071, camada 3). Cada plugin só fala com os destinos dele pela API HTTP do
	 * WordPress. Modo vem do servidor (wp-content/woso-segredos/guarda.php, 'saida' => 'bloquear'); padrão: RELATÓRIO
	 * (só registra o que barraria, evento saida_fora_da_lista). Teria barrado o download do exploit do WP Rocket
	 *. Rank Math: GET/HEAD para qualquer site (verificação de links), por decisão do dono.
	 * "*": qualquer host para GET/HEAD. Domínio com ponto na frente: ele e os subdomínios.
	 */
	const SAIDA_LISTA = array(
		'_todos'                                       => array( 'api.wordpress.org', 'nginx', 'localhost', '127.0.0.1' ),
		'core'                                         => array( '.wordpress.org', '.w.org', 'rpc.pingomatic.com', '*' ),
		'plugin:elementor'                             => array( '.elementor.com', '.elementor.red', 'fonts.googleapis.com', 'fonts.gstatic.com' ),
		'plugin:elementor-pro'                         => array( '.elementor.com', '.elementor.red', 'www.google.com', 'www.recaptcha.net', 'challenges.cloudflare.com' ),
		'plugin:seo-by-rank-math'                      => array( '.rankmath.com', 'api.indexnow.org', '.googleapis.com', 'accounts.google.com', 'www.google.com', 'www.bing.com', '*' ),
		'plugin:seo-by-rank-math-pro'                  => array( '.rankmath.com', 'api.indexnow.org', '.googleapis.com', 'accounts.google.com', 'www.google.com', 'www.bing.com', '*' ),
		'plugin:insert-headers-and-footers'            => array( '.wpcode.com' ),
		'plugin:redis-cache'                           => array(),
		'plugin:all-in-one-wp-security-and-firewall'   => array( '.wordpress.org', 'challenges.cloudflare.com', 'developers.google.com', 'www.bing.com', 'ipinfo.io', 'ip-api.com', 'ident.me', 'tnedi.me', 'ipecho.net', 'api.ipify.org', 'teamupdraft.com', '.updraftplus.com' ),
		'plugin:all-in-one-wp-security-and-firewall-premium' => array( 'ip-api.com', 'ipinfo.io', 'teamupdraft.com', '.updraftplus.com', '.wordpress.org' ),
		'tema:hello-elementor'                         => array( '.elementor.com' ),
		'tema:hello-elementor-child'                   => array( '.elementor.com' ),
		'mu:woso-mailer'                               => array( 'login.microsoftonline.com', 'graph.microsoft.com' ),
		'mu:woso-captcha'                              => array( 'challenges.cloudflare.com', 'www.google.com', 'www.recaptcha.net' ),
		'mu:woso-guarda'                               => array( 'challenges.cloudflare.com' ),
	);

	/** Plugin, tema ou mu-plugin que chamou a API HTTP (primeiro arquivo depois do apply_filters). */
	private static function origem_http() {
		$plugins = wp_normalize_path( WP_PLUGIN_DIR ) . '/';
		$mu      = wp_normalize_path( WPMU_PLUGIN_DIR ) . '/';
		$temas   = wp_normalize_path( get_theme_root() ) . '/';
		$depois  = false;
		foreach ( debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 40 ) as $f ) { // phpcs:ignore
			if ( ! $depois ) {
				$depois = isset( $f['function'], $f['class'] ) && 'apply_filters' === $f['function'] && 'WP_Hook' === $f['class'];
				continue;
			}
			$arq = isset( $f['file'] ) ? wp_normalize_path( $f['file'] ) : '';
			if ( '' === $arq ) {
				continue;
			}
			if ( 0 === strpos( $arq, $plugins ) ) {
				return 'plugin:' . strtok( substr( $arq, strlen( $plugins ) ), '/' );
			}
			if ( 0 === strpos( $arq, $mu ) ) {
				return 'mu:' . basename( $arq, '.php' );
			}
			if ( 0 === strpos( $arq, $temas ) ) {
				return 'tema:' . strtok( substr( $arq, strlen( $temas ) ), '/' );
			}
		}
		return 'core';
	}

	private static function host_na_lista( $host, $lista, $metodo ) {
		foreach ( $lista as $item ) {
			if ( '*' === $item ) {
				if ( in_array( $metodo, array( 'GET', 'HEAD' ), true ) ) {
					return true;
				}
				continue;
			}
			if ( '.' === $item[0] ? ( $host === substr( $item, 1 ) || substr( $host, -strlen( $item ) ) === $item ) : $host === $item ) {
				return true;
			}
		}
		return false;
	}

	public static function filtro_saida( $pre, $args, $url ) {
		if ( false !== $pre ) {
			return $pre;
		}
		$host = strtolower( (string) wp_parse_url( (string) $url, PHP_URL_HOST ) );
		if ( '' === $host ) {
			return $pre;
		}
		$site = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		if ( $host === $site || 'www.' . $host === $site || $host === 'www.' . $site ) {
			return $pre;
		}
		$metodo = strtoupper( isset( $args['method'] ) ? (string) $args['method'] : 'GET' );
		$origem = self::origem_http();
		$lista  = array_merge( self::SAIDA_LISTA['_todos'], isset( self::SAIDA_LISTA[ $origem ] ) ? self::SAIDA_LISTA[ $origem ] : array() );
		if ( self::host_na_lista( $host, $lista, $metodo ) ) {
			return $pre;
		}
		$s         = self::segredos();
		$bloquear  = isset( $s['saida'] ) && 'bloquear' === $s['saida'];
		$chave     = 'woso_guarda_saida_' . md5( $origem . '|' . $host . '|' . ( $bloquear ? 'b' : 'r' ) );
		if ( false === get_transient( $chave ) ) {             // no máximo um evento por origem e destino por hora
			set_transient( $chave, 1, HOUR_IN_SECONDS );
			self::evento( 'saida_fora_da_lista', array( 'origem' => substr( $origem, 0, 80 ), 'host' => substr( $host, 0, 120 ),
				'metodo' => substr( $metodo, 0, 10 ), 'modo' => $bloquear ? 'bloqueado' : 'relatorio' ) );
		}
		return $bloquear ? new WP_Error( 'woso_saida_bloqueada', 'Destino fora da lista de saída do site (WP OpenSentinel).' ) : $pre;
	}

	/**
	 * Coletor dos avisos de CSP (modo relatório). Chamado no carregamento deste arquivo, ANTES de o WordPress carregar
	 * plugins e tema: cada aviso custa uma fração de uma página. Só PHP puro aqui.
	 */
	public static function csp_cedo() {
		$corpo = (string) file_get_contents( 'php://input', false, null, 0, 8193 );
		if ( '' !== $corpo && strlen( $corpo ) <= 8192 ) {
			$j = json_decode( $corpo, true );
			$r = ( is_array( $j ) && isset( $j['csp-report'] ) && is_array( $j['csp-report'] ) ) ? $j['csp-report'] : null;
			if ( ! $r && is_array( $j ) && isset( $j[0]['body'] ) && is_array( $j[0]['body'] ) ) {   // formato Reporting API
				$b = $j[0]['body'];
				$r = array( 'effective-directive' => isset( $b['effectiveDirective'] ) ? $b['effectiveDirective'] : '',
					'blocked-uri' => isset( $b['blockedURL'] ) ? $b['blockedURL'] : '', 'document-uri' => isset( $b['documentURL'] ) ? $b['documentURL'] : '' );
			}
			if ( $r ) {
				$alvo = (string) ( isset( $r['blocked-uri'] ) ? $r['blocked-uri'] : '' );
				if ( in_array( $alvo, array( 'inline', 'eval', 'self', 'data', 'blob', 'wasm-eval' ), true ) ) {
					$host = $alvo;
				} else {
					$h    = parse_url( $alvo, PHP_URL_HOST ); // phpcs:ignore
					$host = $h ? substr( strtolower( (string) $h ), 0, 120 ) : substr( preg_replace( '/[^a-z:-]/i', '', $alvo ), 0, 20 );
				}
				$dir   = isset( $r['effective-directive'] ) ? (string) $r['effective-directive'] : ( isset( $r['violated-directive'] ) ? (string) strtok( (string) $r['violated-directive'], ' ' ) : '' );
				$linha = json_encode( array(
					't'    => time(),
					'dir'  => substr( preg_replace( '/[^a-z-]/i', '', $dir ), 0, 40 ),
					'host' => $host,
					'pag'  => substr( (string) parse_url( (string) ( isset( $r['document-uri'] ) ? $r['document-uri'] : '' ), PHP_URL_PATH ), 0, 150 ), // phpcs:ignore
				), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
				$arq = '/var/log/woso/csp.log';
				if ( false !== $linha && ( ! file_exists( $arq ) || filesize( $arq ) < 5 * 1024 * 1024 ) ) {
					@file_put_contents( $arq, $linha . "\n", FILE_APPEND | LOCK_EX ); // phpcs:ignore
				}
			}
		}
		http_response_code( 204 );
		header( 'Cache-Control: no-store' );
		exit;
	}

	public static function sufixo_salt( $salt, $esquema ) {
		if ( self::aios_ativo() && '1' === self::aios_opcao( 'aiowps_enable_salt_postfix' ) ) {
			return $salt;
		}
		$s = self::segredos();
		return empty( $s['sal'] ) ? $salt : $salt . $s['sal'];
	}

	// ------------------------------------------------------------------ segredos e cifra

	/** wp-content/woso-segredos/guarda.php (root:www-data 640, gravado pelo host): chave da cifra e sufixo do salt. */
	private static function segredos() {
		if ( null === self::$segredos ) {
			$arq            = WP_CONTENT_DIR . '/woso-segredos/guarda.php';
			$s              = is_readable( $arq ) ? include $arq : array();
			self::$segredos = is_array( $s ) ? $s : array();
		}
		return self::$segredos;
	}

	private static function chave() {
		$s = self::segredos();
		$k = isset( $s['chave'] ) ? base64_decode( (string) $s['chave'], true ) : false;
		return ( false !== $k && SODIUM_CRYPTO_SECRETBOX_KEYBYTES === strlen( $k ) ) ? $k : false;
	}

	private static function cifrar( $texto ) {
		$k = self::chave();
		if ( false === $k ) {
			return false;
		}
		$n = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		return 'v1:' . base64_encode( $n . sodium_crypto_secretbox( $texto, $n, $k ) );
	}

	private static function decifrar( $guardado ) {
		$k = self::chave();
		if ( false === $k || ! is_string( $guardado ) || 0 !== strpos( $guardado, 'v1:' ) ) {
			return false;
		}
		$b = base64_decode( substr( $guardado, 3 ), true );
		if ( false === $b || strlen( $b ) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ) {
			return false;
		}
		$t = sodium_crypto_secretbox_open( substr( $b, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ),
			substr( $b, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES ), $k );
		return false === $t ? false : $t;
	}

	// ------------------------------------------------------------------ TOTP (RFC 6238 / 4226)

	public static function hotp( $chave, $contador ) {
		$h = hash_hmac( 'sha1', pack( 'J', $contador ), $chave, true );
		$o = ord( $h[19] ) & 0x0f;
		$v = ( ( ord( $h[ $o ] ) & 0x7f ) << 24 ) | ( ord( $h[ $o + 1 ] ) << 16 ) | ( ord( $h[ $o + 2 ] ) << 8 ) | ord( $h[ $o + 3 ] );
		return str_pad( (string) ( $v % 1000000 ), 6, '0', STR_PAD_LEFT );
	}

	public static function base32( $bin ) {
		$alf = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
		$bits = '';
		foreach ( str_split( $bin ) as $c ) {
			$bits .= str_pad( decbin( ord( $c ) ), 8, '0', STR_PAD_LEFT );
		}
		$saida = '';
		foreach ( str_split( $bits, 5 ) as $g ) {
			$saida .= $alf[ bindec( str_pad( $g, 5, '0' ) ) ];
		}
		return $saida;
	}

	public static function tem_2fa( $user_id ) {
		return '' !== (string) get_user_meta( $user_id, self::META_TOTP, true );
	}

	/** Confere o código (TOTP, janela de ±1 passo, sem reuso; ou código de emergência, uso único). */
	private static function conferir_codigo( $user_id, $codigo ) {
		$codigo = preg_replace( '/[\s-]+/', '', (string) $codigo );
		if ( ! preg_match( '/^[A-Za-z0-9]{6,32}$/D', $codigo ) ) {
			return false;
		}

		// Serializa o consumo entre workers, inclusive para contas antigas sem passo gravado.
		global $wpdb;
		$lock = hash( 'sha256', DB_NAME . ':' . $wpdb->usermeta . ':woso-2fa:' . $user_id );
		if ( '1' !== (string) $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK(%s, 2)', $lock ) ) ) {
			return false;
		}
		try {
			wp_cache_delete( $user_id, 'user_meta' );
			return self::consumir_codigo( $user_id, $codigo );
		} finally {
			$wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK(%s)', $lock ) );
		}
	}

	private static function consumir_codigo( $user_id, $codigo ) {
		if ( preg_match( '/^\d{6}$/', $codigo ) ) {
			$chave = self::decifrar( get_user_meta( $user_id, self::META_TOTP, true ) );
			if ( false === $chave ) {
				self::evento( 'erro_2fa', array( 'uid' => (int) $user_id, 'motivo' => 'segredo ilegível (chave da cifra ausente?)' ) );
				return false;
			}
			$passo  = (int) floor( time() / 30 );
			$ultimo = (int) get_user_meta( $user_id, self::META_PASSO, true );
			foreach ( array( 0, -1, 1 ) as $d ) {
				$p = $passo + $d;
				if ( $p > $ultimo && hash_equals( self::hotp( $chave, $p ), $codigo ) ) {
					return (bool) update_user_meta( $user_id, self::META_PASSO, $p, $ultimo );
				}
			}
			return false;
		}
		if ( preg_match( '/^[A-Za-z0-9]{6,32}$/', $codigo ) ) {
			$lista = get_user_meta( $user_id, self::META_EMERGENCIA, true );
			if ( is_array( $lista ) ) {
				foreach ( $lista as $i => $h ) {
					if ( is_string( $h ) && password_verify( $codigo, $h ) ) {
						$restantes = $lista;
						unset( $restantes[ $i ] );
						if ( ! update_user_meta( $user_id, self::META_EMERGENCIA, array_values( $restantes ), $lista ) ) {
							return false;
						}
						self::evento( '2fa_emergencia_usado', array( 'uid' => (int) $user_id, 'restantes' => count( $restantes ) ) );
						return true;
					}
				}
			}
		}
		return false;
	}

	private static function novos_codigos_emergencia( $user_id ) {
		$alf     = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
		$codigos = array();
		$hashes  = array();
		for ( $i = 0; $i < self::N_EMERGENCIA; $i++ ) {
			$c = '';
			for ( $j = 0; $j < 10; $j++ ) {
				$c .= $alf[ random_int( 0, strlen( $alf ) - 1 ) ];
			}
			$codigos[] = $c;
			$hashes[]  = password_hash( $c, PASSWORD_DEFAULT );
		}
		update_user_meta( $user_id, self::META_EMERGENCIA, $hashes );
		return $codigos;
	}

	/** Grava o segredo (bruto) como 2FA ativo do usuário. Usado pela configuração no perfil e pela migração do AIOS. */
	public static function gravar_segredo( $user_id, $segredo_bruto, $codigos_emergencia = null ) {
		$c = self::cifrar( $segredo_bruto );
		if ( false === $c ) {
			return new WP_Error( 'woso_sem_chave', 'Chave da cifra ausente (wp-content/woso-segredos/guarda.php).' );
		}
		update_user_meta( $user_id, self::META_TOTP, $c );
		update_user_meta( $user_id, self::META_PASSO, (int) floor( time() / 30 ) - 2 );
		delete_user_meta( $user_id, self::META_PENDENTE );
		if ( is_array( $codigos_emergencia ) ) {
			update_user_meta( $user_id, self::META_EMERGENCIA, array_map( function ( $x ) {
				return password_hash( $x, PASSWORD_DEFAULT );
			}, $codigos_emergencia ) );
		}
		self::evento( '2fa_ativado', array( 'uid' => (int) $user_id ) );
		return true;
	}

	// ------------------------------------------------------------------ telas de login

	public static function campo_isca() {
		// Fora da tela e fora da ordem de tabulação; leitores de tela também não leem.
		echo '<p style="position:absolute;left:-9999px;top:auto;width:1px;height:1px;overflow:hidden" aria-hidden="true">'
			. '<label>Site<input type="text" name="' . esc_attr( self::CAMPO_ISCA ) . '" value="" tabindex="-1" autocomplete="off"></label></p>';
	}

	public static function campos_login() {
		// O código do 2FA NÃO fica aqui: vem numa 2ª tela, depois de usuário e senha certos (como no AIOS). Junto com
		// usuário e senha, o campo atrapalha o preenchimento automático dos gerenciadores de senha.
		if ( self::opcao( 'isca_login' ) ) {
			self::campo_isca();
		}
		if ( self::opcao( 'ts_login' ) ) {
			self::widget_turnstile();
		}
	}

	public static function campos_senha_perdida() {
		if ( self::opcao( 'isca_senha' ) ) {
			self::campo_isca();
		}
		if ( self::opcao( 'ts_senha' ) ) {
			self::widget_turnstile();
		}
	}

	public static function campos_cadastro() {
		if ( self::opcao( 'isca_cadastro' ) ) {
			self::campo_isca();
		}
		if ( self::opcao( 'ts_cadastro' ) ) {
			self::widget_turnstile();
		}
	}

	private static function widget_turnstile() {
		if ( self::turnstile_ativo() ) {
			echo '<div class="cf-turnstile" data-sitekey="' . esc_attr( self::env( 'WOSO_TURNSTILE_SITE_KEY' ) ) . '" data-size="flexible" style="margin-bottom:16px"></div>';
		}
	}

	public static function scripts_login() {
		if ( self::turnstile_ativo() ) {
			// O widget do Turnstile tem 300 px; a caixa padrão do login só tem 272 px por dentro.
			wp_add_inline_style( 'login', '#login{width:360px;max-width:calc(100vw - 24px)}.login .cf-turnstile{min-height:65px}' );
			wp_enqueue_script( 'woso-turnstile', 'https://challenges.cloudflare.com/turnstile/v0/api.js', array(), null, array( 'strategy' => 'async', 'in_footer' => false ) ); // phpcs:ignore
		}
	}

	private static function isca_preenchida() {
		return isset( $_POST[ self::CAMPO_ISCA ] ) && '' !== trim( (string) wp_unslash( $_POST[ self::CAMPO_ISCA ] ) ); // phpcs:ignore
	}

	/** true = passou; false = recusado; null = Cloudflare indisponível (o login segue: senha e 2FA ainda valem). */
	private static function turnstile_ok() {
		$token = isset( $_POST['cf-turnstile-response'] ) ? (string) wp_unslash( $_POST['cf-turnstile-response'] ) : ''; // phpcs:ignore
		if ( '' === $token || strlen( $token ) > 4096 ) {
			return false;
		}
		$r = wp_remote_post( 'https://challenges.cloudflare.com/turnstile/v0/siteverify', array(
			'timeout' => 6,
			'body'    => array(
				'secret'   => self::env( 'WOSO_TURNSTILE_SECRET' ),
				'response' => $token,
				'remoteip' => self::ip(),
			),
		) );
		if ( is_wp_error( $r ) || 200 !== (int) wp_remote_retrieve_response_code( $r ) ) {
			self::evento( 'turnstile_indisponivel', array() );
			return null;
		}
		$j = json_decode( wp_remote_retrieve_body( $r ), true );
		return is_array( $j ) && ! empty( $j['success'] );
	}

	/** Portão do login: roda depois da senha (prioridade 99) e pode recusar o que o núcleo aceitou, nunca o contrário. */
	public static function portao_autenticacao( $user, $username, $password ) {
		if ( ! isset( $_POST['log'] ) && ! isset( $_POST['pwd'] ) ) { // phpcs:ignore -- só o POST do formulário
			return $user;
		}
		if ( self::opcao( 'isca_login' ) && self::isca_preenchida() ) {
			return new WP_Error( 'woso_isca', 'isca' );
		}
		$nome = strtolower( trim( (string) $username ) );
		if ( '' !== $nome && in_array( $nome, self::nomes_proibidos(), true ) ) {
			return new WP_Error( 'woso_nome_proibido', 'nome proibido' );
		}
		if ( self::opcao( 'ts_login' ) && self::turnstile_ativo() && false === self::turnstile_ok() ) {
			return new WP_Error( 'woso_captcha', 'captcha' );
		}
		if ( $user instanceof WP_User && empty( $user->roles ) ) {
			return new WP_Error( 'woso_sem_papel', 'sem papel' );
		}
		if ( $user instanceof WP_User && get_user_meta( $user->ID, self::META_PENDENTE_CADASTRO, true ) ) {
			return new WP_Error( 'woso_pendente', 'cadastro pendente' );
		}
		if ( ! ( $user instanceof WP_User ) || ! self::dois_fatores_ativo() ) {
			return $user;
		}
		if ( self::tem_2fa( $user->ID ) ) {
			$codigo = isset( $_POST[ self::CAMPO_CODIGO ] ) ? (string) wp_unslash( $_POST[ self::CAMPO_CODIGO ] ) : ''; // phpcs:ignore
			if ( '' === trim( $codigo ) && isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow'] ) {
				self::segunda_etapa( $user );   // não volta: manda para a tela do código
			}
			if ( ! self::conferir_codigo( $user->ID, $codigo ) ) {
				return new WP_Error( 'woso_2fa', '2fa' );
			}
		} elseif ( user_can( $user, 'manage_options' ) ) {
			// Administrador sem 2FA não entra (com o AIOS ativo, vale o 2FA dele). Para configurar o primeiro 2FA de um
			// admin novo: wp woso-guarda permitir_sem_2fa <id> no servidor (vale 30 min).
			if ( (int) get_transient( 'woso_guarda_sem2fa_' . (int) $user->ID ) < time() ) {
				self::evento( 'admin_sem_2fa', array( 'uid' => (int) $user->ID, 'recusado' => 1 ) );
				return new WP_Error( 'woso_admin_sem_2fa', 'admin sem 2fa' );
			}
			self::evento( 'admin_sem_2fa', array( 'uid' => (int) $user->ID, 'liberado_pelo_servidor' => 1 ) );
		}
		return $user;
	}

	const ETAPA_S = 300;   // a 2ª tela vale 5 min
	const ETAPA_MAX = 5;   // códigos errados antes de voltar ao começo

	/**
	 * Usuário e senha certos, falta o código: guarda uma etapa (16 bytes aleatórios, presa ao IP, 5 min, uso único) e
	 * manda para a tela do código. Sessão só é criada depois do código certo.
	 */
	private static function segunda_etapa( $user ) {
		$t = bin2hex( random_bytes( 16 ) );
		set_transient( 'woso_guarda_etapa_' . $t, array(
			'uid'     => (int) $user->ID,
			'ip'      => self::ip(),
			'ate'     => time() + self::ETAPA_S,
			'lembrar' => ! empty( $_POST['rememberme'] ), // phpcs:ignore
			'para'    => isset( $_REQUEST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) ) : '', // phpcs:ignore
			'erros'   => 0,
		), self::ETAPA_S );
		nocache_headers();
		wp_safe_redirect( add_query_arg( array( 'action' => 'woso_2fa', 'woso_t' => $t ), wp_login_url() ) );
		exit;
	}

	/** Tela do código (wp-login.php?action=woso_2fa). */
	public static function tela_2fa() {
		$t     = isset( $_REQUEST['woso_t'] ) ? preg_replace( '/[^a-f0-9]/', '', (string) wp_unslash( $_REQUEST['woso_t'] ) ) : ''; // phpcs:ignore
		$chave = 'woso_guarda_etapa_' . $t;
		$d     = 32 === strlen( $t ) ? get_transient( $chave ) : false;
		$volta = function () use ( $chave ) {
			delete_transient( $chave );
			wp_safe_redirect( add_query_arg( 'woso_2fa', 'expirou', wp_login_url() ) );
			exit;
		};
		if ( ! is_array( $d ) || (int) $d['ate'] < time() || $d['ip'] !== self::ip() || ! ( $u = get_userdata( (int) $d['uid'] ) ) ) { // phpcs:ignore
			$volta();
		}
		nocache_headers();
		$erro = null;
		if ( 'POST' === $_SERVER['REQUEST_METHOD'] ) { // phpcs:ignore
			$codigo = isset( $_POST[ self::CAMPO_CODIGO ] ) ? (string) wp_unslash( $_POST[ self::CAMPO_CODIGO ] ) : ''; // phpcs:ignore
			if ( self::conferir_codigo( $u->ID, $codigo ) ) {
				delete_transient( $chave );
				wp_set_auth_cookie( $u->ID, ! empty( $d['lembrar'] ), is_ssl() );
				do_action( 'wp_login', $u->user_login, $u );
				$para = '' !== $d['para'] ? $d['para'] : admin_url();
				$para = apply_filters( 'login_redirect', $para, $d['para'], $u );
				wp_safe_redirect( $para ? $para : admin_url() );
				exit;
			}
			do_action( 'wp_login_failed', $u->user_login, new WP_Error( 'woso_2fa', '2fa' ) );
			$d['erros'] = (int) $d['erros'] + 1;
			if ( $d['erros'] >= self::ETAPA_MAX ) {
				$volta();
			}
			set_transient( $chave, $d, max( 1, (int) $d['ate'] - time() ) );
			$erro = new WP_Error( 'woso_2fa', '<strong>Erro:</strong> código incorreto. Tente de novo.' );
		}
		login_header( 'Verificação em duas etapas', '<p class="message">Digite o código do seu app autenticador (ou um código de emergência).</p>', $erro );
		echo '<form name="woso2fa" id="loginform" action="' . esc_url( add_query_arg( 'action', 'woso_2fa', wp_login_url() ) ) . '" method="post" autocomplete="off">'
			. '<input type="hidden" name="woso_t" value="' . esc_attr( $t ) . '">'
			. '<p><label for="' . esc_attr( self::CAMPO_CODIGO ) . '">Código de verificação</label>'
			. '<input type="text" name="' . esc_attr( self::CAMPO_CODIGO ) . '" id="' . esc_attr( self::CAMPO_CODIGO ) . '" class="input" value="" size="20"'
			. ' autocomplete="one-time-code" inputmode="numeric" spellcheck="false" autofocus required></p>'
			. '<p class="submit"><input type="submit" class="button button-primary button-large" value="Entrar"></p></form>'
			. '<p id="nav"><a href="' . esc_url( wp_login_url() ) . '">Voltar e entrar de novo</a></p>';
		login_footer( self::CAMPO_CODIGO );
		exit;
	}

	public static function mensagem_login( $m ) {
		if ( isset( $_GET['woso_2fa'] ) && 'expirou' === $_GET['woso_2fa'] ) { // phpcs:ignore
			$m .= '<p class="message">A verificação expirou ou teve códigos errados demais. Entre de novo.</p>';
		}
		return $m;
	}

	public static function validar_senha_perdida( $erros ) {
		if ( self::opcao( 'isca_senha' ) && self::isca_preenchida() ) {
			self::evento( 'login_falha', array( 'motivo' => 'isca', 'tela' => 'senha_perdida' ) );
			$erros->add( 'woso_isca', 'isca' );
		} elseif ( self::opcao( 'ts_senha' ) && self::turnstile_ativo() && false === self::turnstile_ok() ) {
			$erros->add( 'woso_captcha', 'captcha' );
		}
	}

	public static function validar_cadastro( $erros ) {
		if ( self::opcao( 'isca_cadastro' ) && self::isca_preenchida() ) {
			self::evento( 'login_falha', array( 'motivo' => 'isca', 'tela' => 'cadastro' ) );
			$erros->add( 'woso_isca', 'isca' );
		} elseif ( self::opcao( 'ts_cadastro' ) && self::turnstile_ativo() && false === self::turnstile_ok() ) {
			$erros->add( 'woso_captcha', 'captcha' );
		}
		return $erros;
	}

	public static function registrar_falha( $username, $erro = null ) {
		$codigo = is_wp_error( $erro ) ? $erro->get_error_code() : '';
		$inex   = self::opcao( 'inexistente_na_hora' ) ? 'usuario_inexistente' : 'inexistente'; // só o primeiro bloqueia na hora
		$mapa   = array(
			'invalid_username'   => $inex,
			'invalid_email'      => $inex,
			'woso_pendente'      => 'pendente',
			'incorrect_password' => 'senha',
			'woso_isca'          => 'isca',
			'woso_nome_proibido' => 'nome_proibido',
			'woso_captcha'       => 'captcha',
			'woso_2fa'           => '2fa',
			'woso_sem_papel'     => 'sem_papel',
			'woso_admin_sem_2fa' => 'admin_sem_2fa',
			'empty_username'     => 'vazio',
			'empty_password'     => 'vazio',
		);
		self::evento( 'login_falha', array(
			'motivo' => isset( $mapa[ $codigo ] ) ? $mapa[ $codigo ] : 'outro',
			'u'      => substr( hash( 'sha256', strtolower( (string) $username ) ), 0, 12 ),
		) );
	}

	public static function mensagem_generica( $msg ) {
		// Na tela do código (2ª etapa) usuário e senha já conferiram: a mensagem pode dizer que o código está errado.
		$etapa2 = isset( $_REQUEST['action'] ) && 'woso_2fa' === $_REQUEST['action']; // phpcs:ignore
		if ( $etapa2 || ! self::opcao( 'msg_generica' ) || '' === trim( wp_strip_all_tags( (string) $msg ) ) ) {
			return $msg;
		}
		return '<strong>Erro:</strong> não foi possível entrar. Confira os dados e tente de novo.';
	}

	public static function registrar_login( $login, $user ) {
		self::evento( 'login_ok', array( 'uid' => (int) $user->ID, 'papel' => implode( ',', (array) $user->roles ) ) );
	}

	// ------------------------------------------------------------------ 2FA no perfil

	public static function aviso_admin_sem_2fa() {
		if ( ! self::dois_fatores_ativo() || ! current_user_can( 'manage_options' ) || self::tem_2fa( get_current_user_id() ) ) {
			return;
		}
		echo '<div class="notice notice-error"><p><strong>WP OpenSentinel:</strong> sua conta de administrador está sem 2FA. '
			. '<a href="' . esc_url( self::url_2fa( get_current_user_id() ) ) . '">Configurar agora</a>.</p></div>';
	}

	/** Endereço da página do 2FA (Usuários → Verificação em duas etapas). */
	public static function url_2fa( $uid ) {
		$base = current_user_can( 'edit_users' ) ? 'users.php' : 'profile.php';   // o mesmo critério do add_users_page
		$args = array( 'page' => 'woso-guarda-2fa' );
		if ( (int) $uid !== get_current_user_id() ) {
			$args['user_id'] = (int) $uid;
		}
		return add_query_arg( $args, admin_url( $base ) );
	}

	public static function menu_2fa() {
		add_users_page( 'Verificação em duas etapas', 'Verificação em duas etapas', 'read', 'woso-guarda-2fa', array( __CLASS__, 'pagina_2fa' ) );
	}

	/**
	 * No perfil, só o estado e um link: o perfil do WordPress já é um <form>, e formulário dentro de formulário faz o
	 * navegador mandar o perfil inteiro (o WordPress recusa com "o link expirou").
	 */
	public static function perfil_2fa( $usuario ) {
		$proprio = get_current_user_id() === (int) $usuario->ID;
		if ( ! $proprio && ! current_user_can( 'edit_users' ) ) {
			return;
		}
		$ativo = self::tem_2fa( $usuario->ID );
		echo '<h2 id="woso-guarda-2fa">Verificação em duas etapas (WP OpenSentinel)</h2><table class="form-table" role="presentation"><tr><th>Estado</th><td>'
			. '<p><strong>' . ( $ativo ? 'Ativo' : 'Desligado' ) . '</strong></p>'
			. '<p><a class="button" href="' . esc_url( self::url_2fa( $usuario->ID ) ) . '">' . ( $proprio ? 'Gerenciar a verificação em duas etapas' : 'Gerenciar o 2FA deste usuário' ) . '</a></p>'
			. '</td></tr></table>';
	}

	/** Página própria do 2FA: configurar, trocar a chave, códigos de emergência, desligar. */
	public static function pagina_2fa() {
		$eu  = get_current_user_id();
		$uid = isset( $_GET['user_id'] ) ? (int) $_GET['user_id'] : $eu; // phpcs:ignore
		$usuario = get_userdata( $uid );
		if ( ! $usuario || ( $uid !== $eu && ! current_user_can( 'edit_users' ) ) || ! current_user_can( 'edit_user', $uid ) ) {
			wp_die( 'Sem permissão.', '', array( 'response' => 403 ) );
		}
		$proprio = $uid === $eu;
		$ativo   = self::tem_2fa( $uid );
		$lista   = get_user_meta( $uid, self::META_EMERGENCIA, true );
		$restam  = is_array( $lista ) ? count( $lista ) : 0;
		$mostrar = $proprio ? self::ler_mostrar() : null;
		$msg     = isset( $_GET['woso_2fa'] ) ? sanitize_key( wp_unslash( $_GET['woso_2fa'] ) ) : ''; // phpcs:ignore
		echo '<div class="wrap"><h1>Verificação em duas etapas' . ( $proprio ? '' : ' de ' . esc_html( $usuario->display_name ) ) . '</h1>';
		$avisos = array(
			'erro'       => array( 'error', 'Código incorreto. Nada foi alterado. Confira se o relógio do celular está certo e use o código atual (muda a cada 30 s).' ),
			'pendente'   => array( 'info', 'Chave nova gerada. Siga os passos abaixo para confirmar.' ),
			'ativado'    => array( 'success', '2FA ativado com a chave nova. Guarde os códigos de emergência abaixo agora.' ),
			'emergencia' => array( 'success', 'Códigos de emergência novos gerados. Os antigos não valem mais.' ),
			'desligado'  => array( 'warning', '2FA desligado.' ),
		);
		if ( isset( $avisos[ $msg ] ) ) {
			echo '<div class="notice notice-' . esc_attr( $avisos[ $msg ][0] ) . '"><p>' . esc_html( $avisos[ $msg ][1] ) . '</p></div>';
		}
		if ( self::aios_ativo() ) {
			echo '<div class="notice notice-info inline"><p>O AIOS ainda está ativo: o login ainda usa o 2FA dele. O que você configurar aqui passa a valer quando o WP OpenSentinel assumir o login.</p></div>';
		}
		echo '<p><strong>Estado:</strong> ' . ( $ativo ? 'ativo · códigos de emergência restantes: ' . (int) $restam : 'desligado' ) . '</p>';
		if ( is_array( $mostrar ) && ! empty( $mostrar['codigos'] ) ) {
			echo '<div style="background:#fff;border:2px solid #1e7e34;padding:12px 16px;max-width:640px;margin:12px 0"><p><strong>Códigos de emergência</strong> (cada um vale uma vez; guarde no gerenciador de senhas AGORA, não aparecem de novo):</p>'
				. '<p><code style="font-size:1.1em;line-height:2">' . esc_html( implode( '  ', $mostrar['codigos'] ) ) . '</code></p></div>';
		}
		$url  = admin_url( 'admin-post.php' );
		$form = function ( $acao, $rotulo, $codigo, $classe = 'button', $rotulo_codigo = 'Código do app' ) use ( $url, $uid ) {
			echo '<form method="post" action="' . esc_url( $url ) . '" style="margin:8px 0">';
			echo '<input type="hidden" name="action" value="woso_guarda_2fa"><input type="hidden" name="acao" value="' . esc_attr( $acao ) . '">';
			echo '<input type="hidden" name="uid" value="' . (int) $uid . '">';
			wp_nonce_field( 'woso_guarda_2fa_' . $acao . '_' . (int) $uid );
			if ( $codigo ) {
				echo '<label>' . esc_html( $rotulo_codigo ) . ': <input type="text" name="codigo" inputmode="numeric" autocomplete="one-time-code" placeholder="000000" size="10" required></label> ';
			}
			echo '<button class="' . esc_attr( $classe ) . '">' . esc_html( $rotulo ) . '</button></form>';
		};
		if ( ! $proprio ) {
			if ( $ativo ) {
				$form( 'desligar_outro', 'Desligar o 2FA deste usuário', false );
			}
			echo '</div>';
			return;
		}
		$pendente = (string) get_user_meta( $uid, self::META_PENDENTE, true );
		if ( '' !== $pendente ) {
			echo '<h2>Passo 2: adicione a chave nova no app e confirme</h2>';
			if ( is_array( $mostrar ) && ! empty( $mostrar['segredo'] ) ) {
				$qr = WOSO_Guarda_QR::svg( $mostrar['uri'] );
				echo '<div style="display:flex;gap:24px;flex-wrap:wrap;align-items:flex-start;background:#fff;border:1px solid #c3c4c7;padding:16px;max-width:760px">';
				if ( '' !== $qr ) {
					echo '<div><p style="margin-top:0"><strong>A) Leia o QR code</strong> com o app autenticador<br><span class="description">(Google Authenticator, Microsoft Authenticator, Authy...: adicionar conta → ler código QR)</span></p>'
						. $qr . '</div>'; // phpcs:ignore -- SVG gerado aqui, só com números
				}
				echo '<div style="flex:1;min-width:260px"><p style="margin-top:0"><strong>' . ( '' !== $qr ? 'B) ou digite a chave' : 'Digite a chave' ) . '</strong> no app<br><span class="description">(adicionar conta → inserir chave de configuração; tipo: baseado em tempo)</span></p>'
					. '<p>Nome da conta: <code>' . esc_html( wp_parse_url( home_url(), PHP_URL_HOST ) ) . '</code></p>'
					. '<p><code style="font-size:1.3em;letter-spacing:3px;background:#f6f7f7;padding:6px 10px;display:inline-block">' . esc_html( trim( chunk_split( $mostrar['segredo'], 4, ' ' ) ) ) . '</code></p>'
					. '<p class="description">Esta chave e o QR aparecem só agora. Não apague a conta antiga do app até confirmar abaixo.</p></div></div>';
			} else {
				echo '<p class="description">A chave nova já foi mostrada uma vez. Se você não a anotou, gere outra no passo 1.</p>';
			}
			$form( 'confirmar', 'Confirmar e ativar', true, 'button button-primary', 'Código da conta NOVA no app' );
			echo '<hr>';
		}
		if ( ! $ativo ) {
			echo '<h2>Passo 1: gerar a chave</h2>';
			$form( 'iniciar', 'Gerar chave e começar', false, 'button button-primary' );
		} else {
			echo '<h2>' . ( '' !== $pendente ? 'Gerar outra chave' : 'Passo 1: trocar a chave (recadastrar no app)' ) . '</h2>'
				. '<p class="description">Use o código da conta que você já tem no app. A chave antiga continua valendo até você confirmar a nova no passo 2.</p>';
			$form( 'iniciar', 'Gerar chave nova', true, 'button button-primary', 'Código atual do app' );
			echo '<h2>Códigos de emergência</h2>';
			$form( 'emergencia', 'Gerar novos códigos de emergência', true );
			echo '<h2>Desligar</h2>';
			$form( 'desligar', 'Desligar 2FA', true );
		}
		echo '</div>';
	}

	/** O que aparece uma vez no perfil (chave nova, códigos de emergência): cifrado no transient, apagado ao ler. */
	private static function guardar_mostrar( $dados ) {
		$c = self::cifrar( wp_json_encode( $dados ) );
		if ( false !== $c ) {
			set_transient( 'woso_guarda_mostrar_' . get_current_user_id(), $c, 10 * MINUTE_IN_SECONDS );
		}
	}

	private static function ler_mostrar() {
		$k = 'woso_guarda_mostrar_' . get_current_user_id();
		$c = get_transient( $k );
		delete_transient( $k );
		$t = $c ? self::decifrar( $c ) : false;
		$d = $t ? json_decode( $t, true ) : null;
		return is_array( $d ) ? $d : null;
	}

	public static function acao_2fa() {
		$acao = isset( $_POST['acao'] ) ? sanitize_key( wp_unslash( $_POST['acao'] ) ) : '';
		$uid  = isset( $_POST['uid'] ) ? (int) $_POST['uid'] : 0;
		check_admin_referer( 'woso_guarda_2fa_' . $acao . '_' . $uid );
		$eu      = get_current_user_id();
		$proprio = $uid === $eu;
		if ( ! $uid || ( ! $proprio && ! current_user_can( 'edit_users' ) ) || ! current_user_can( 'edit_user', $uid ) ) {
			wp_die( 'Sem permissão.', '', array( 'response' => 403 ) );
		}
		if ( get_transient( 'woso_guarda_2fa_freio_' . $eu ) >= 10 ) {
			wp_die( 'Muitas tentativas. Espere 10 minutos.', '', array( 'response' => 429 ) );
		}
		$codigo = isset( $_POST['codigo'] ) ? (string) wp_unslash( $_POST['codigo'] ) : '';
		$volta  = self::url_2fa( $uid );
		$falhou = function () use ( $eu, $volta ) {
			set_transient( 'woso_guarda_2fa_freio_' . $eu, (int) get_transient( 'woso_guarda_2fa_freio_' . $eu ) + 1, 10 * MINUTE_IN_SECONDS );
			self::evento( '2fa_painel_codigo_errado', array( 'uid' => (int) $eu ) );
			wp_safe_redirect( add_query_arg( 'woso_2fa', 'erro', $volta ) );
			exit;
		};
		$aviso = '';
		switch ( $acao ) {
			case 'iniciar':
				if ( ! $proprio ) {
					break;
				}
				// Recadastrar (já tem 2FA): exige o código atual, para quem roubou a sessão não trocar o 2FA do dono.
				if ( self::tem_2fa( $uid ) && ! self::conferir_codigo( $uid, $codigo ) ) {
					$falhou();
				}
				$bruto = random_bytes( 20 );
				$c     = self::cifrar( $bruto );
				if ( false === $c ) {
					wp_die( 'Chave da cifra ausente: avise o responsável técnico.', '', array( 'response' => 500 ) );
				}
				update_user_meta( $uid, self::META_PENDENTE, $c );
				$b32  = self::base32( $bruto );
				$user = get_userdata( $uid );
				$uri  = 'otpauth://totp/' . rawurlencode( wp_parse_url( home_url(), PHP_URL_HOST ) . ':' . $user->user_login )
					. '?secret=' . $b32 . '&issuer=' . rawurlencode( wp_parse_url( home_url(), PHP_URL_HOST ) ) . '&digits=6&period=30';
				self::guardar_mostrar( array( 'segredo' => $b32, 'uri' => $uri ) );
				$aviso = 'pendente';
				break;
			case 'confirmar':
				$bruto = $proprio ? self::decifrar( get_user_meta( $uid, self::META_PENDENTE, true ) ) : false;
				$passo = (int) floor( time() / 30 );
				$ok    = false;
				if ( false !== $bruto ) {
					foreach ( array( 0, -1, 1 ) as $d ) {
						$ok = $ok || hash_equals( self::hotp( $bruto, $passo + $d ), preg_replace( '/\s+/', '', $codigo ) );
					}
				}
				if ( ! $ok ) {
					$falhou();
				}
				self::gravar_segredo( $uid, $bruto );
				self::guardar_mostrar( array( 'codigos' => self::novos_codigos_emergencia( $uid ) ) );
				$aviso = 'ativado';
				break;
			case 'emergencia':
				if ( ! $proprio || ! self::conferir_codigo( $uid, $codigo ) ) {
					$falhou();
				}
				self::guardar_mostrar( array( 'codigos' => self::novos_codigos_emergencia( $uid ) ) );
				self::evento( '2fa_emergencia_novos', array( 'uid' => (int) $uid ) );
				$aviso = 'emergencia';
				break;
			case 'desligar':
				if ( ! $proprio || ! self::conferir_codigo( $uid, $codigo ) ) {
					$falhou();
				}
				// fall through
			case 'desligar_outro':
				if ( 'desligar_outro' === $acao && ( $proprio || ! current_user_can( 'edit_users' ) ) ) {
					break;
				}
				foreach ( array( self::META_TOTP, self::META_PENDENTE, self::META_PASSO, self::META_EMERGENCIA ) as $m ) {
					delete_user_meta( $uid, $m );
				}
				self::evento( '2fa_desligado', array( 'uid' => (int) $uid, 'por' => (int) $eu ) );
				$aviso = 'desligado';
				break;
		}
		wp_safe_redirect( $aviso ? add_query_arg( 'woso_2fa', $aviso, $volta ) : $volta );
		exit;
	}

	// ------------------------------------------------------------------ eventos e auditoria

	public static function ip() {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? (string) $_SERVER['REMOTE_ADDR'] : ''; // o nginx já resolveu o IP real
		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
	}

	public static function evento( $tipo, $dados = array() ) {
		$linha = array_merge( array( 't' => time(), 'ev' => $tipo, 'ip' => self::ip() ), $dados );
		$json  = wp_json_encode( $linha, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
		if ( false === $json || strlen( $json ) > 2000 ) {
			return;
		}
		if ( @filesize( self::LOG ) > 20 * MB_IN_BYTES ) { // phpcs:ignore -- o host lê e esvazia; acima disso, descarta
			return;
		}
		@file_put_contents( self::LOG, $json . "\n", FILE_APPEND | LOCK_EX ); // phpcs:ignore
	}

	public static function aud_logout( $uid = 0 ) {
		self::evento( 'logout', array( 'uid' => (int) $uid ) );
	}
	public static function aud_plugin_ativado( $p ) {
		self::evento( 'plugin_ativado', array( 'plugin' => substr( (string) $p, 0, 200 ), 'por' => get_current_user_id() ) );
	}
	public static function aud_plugin_desativado( $p ) {
		self::evento( 'plugin_desativado', array( 'plugin' => substr( (string) $p, 0, 200 ), 'por' => get_current_user_id() ) );
	}
	public static function aud_atualizacao( $upgrader, $extra ) {
		self::evento( 'atualizacao', array(
			'tipo' => isset( $extra['type'] ) ? (string) $extra['type'] : '',
			'itens' => substr( wp_json_encode( isset( $extra['plugins'] ) ? $extra['plugins'] : ( isset( $extra['themes'] ) ? $extra['themes'] : '' ) ), 0, 500 ),
			'por' => get_current_user_id(),
		) );
	}
	public static function aud_tema( $nome ) {
		self::evento( 'tema_trocado', array( 'tema' => substr( (string) $nome, 0, 100 ), 'por' => get_current_user_id() ) );
	}
	public static function aud_usuario_criado( $uid ) {
		$u = get_userdata( $uid );
		self::evento( 'usuario_criado', array( 'uid' => (int) $uid, 'papel' => $u ? implode( ',', $u->roles ) : '', 'por' => get_current_user_id() ) );
	}
	public static function aud_papel( $uid, $papel, $antigos ) {
		self::evento( 'papel_trocado', array( 'uid' => (int) $uid, 'de' => implode( ',', (array) $antigos ), 'para' => (string) $papel, 'por' => get_current_user_id() ) );
	}
	public static function aud_usuario_apagado( $uid ) {
		self::evento( 'usuario_apagado', array( 'uid' => (int) $uid, 'por' => get_current_user_id() ) );
	}
	public static function aud_perfil( $uid, $antes ) {
		$u = get_userdata( $uid );
		if ( ! $u || ! $antes ) {
			return;
		}
		$mudou = array();
		if ( $u->user_email !== $antes->user_email ) {
			$mudou[] = 'email';
		}
		if ( $u->user_pass !== $antes->user_pass ) {
			$mudou[] = 'senha';
		}
		if ( $mudou ) {
			self::evento( 'perfil', array( 'uid' => (int) $uid, 'mudou' => implode( ',', $mudou ), 'por' => get_current_user_id() ) );
		}
	}
	public static function aud_senha_redefinida( $u ) {
		self::evento( 'senha_redefinida', array( 'uid' => (int) $u->ID ) );
	}
}

/**
 * Gerador de QR code (ISO/IEC 18004, modo byte, correção de erro M, versões 1 a 10), só para mostrar a chave do 2FA.
 * Próprio e local de propósito: a chave não pode passar por serviço externo nem depender de biblioteca de terceiros.
 * Conferido nos testes com um leitor de QR independente (testes/lab-guarda/teste_qr.mjs).
 */
final class WOSO_Guarda_QR {

	// versão => (códigos de correção por bloco, grupos de (quantos blocos, dados por bloco)), nível M
	const BLOCOS = array(
		1 => array( 10, array( array( 1, 16 ) ) ), 2 => array( 16, array( array( 1, 28 ) ) ), 3 => array( 26, array( array( 1, 44 ) ) ),
		4 => array( 18, array( array( 2, 32 ) ) ), 5 => array( 24, array( array( 2, 43 ) ) ), 6 => array( 16, array( array( 4, 27 ) ) ),
		7 => array( 18, array( array( 4, 31 ) ) ), 8 => array( 22, array( array( 2, 38 ), array( 2, 39 ) ) ),
		9 => array( 22, array( array( 3, 36 ), array( 2, 37 ) ) ), 10 => array( 26, array( array( 4, 43 ), array( 1, 44 ) ) ),
	);
	const ALINHAMENTO = array( 1 => array(), 2 => array( 6, 18 ), 3 => array( 6, 22 ), 4 => array( 6, 26 ), 5 => array( 6, 30 ),
		6 => array( 6, 34 ), 7 => array( 6, 22, 38 ), 8 => array( 6, 24, 42 ), 9 => array( 6, 26, 46 ), 10 => array( 6, 28, 50 ) );

	private static function mul( $x, $y ) {          // produto no corpo GF(256), polinômio 0x11D
		$z = 0;
		for ( $i = 7; $i >= 0; $i-- ) {
			$z = ( ( $z << 1 ) ^ ( ( $z >> 7 ) * 0x11D ) ) & 0xFFFF;
			$z ^= ( ( $y >> $i ) & 1 ) * $x;
		}
		return $z & 0xFF;
	}

	private static function correcao( array $dados, $grau ) {   // códigos Reed-Solomon de um bloco
		$div        = array_fill( 0, $grau, 0 );
		$div[ $grau - 1 ] = 1;
		$raiz       = 1;
		for ( $i = 0; $i < $grau; $i++ ) {
			for ( $j = 0; $j < $grau; $j++ ) {
				$div[ $j ] = self::mul( $div[ $j ], $raiz );
				if ( $j + 1 < $grau ) {
					$div[ $j ] ^= $div[ $j + 1 ];
				}
			}
			$raiz = self::mul( $raiz, 2 );
		}
		$resto = array_fill( 0, $grau, 0 );
		foreach ( $dados as $b ) {
			$fator   = $b ^ array_shift( $resto );
			$resto[] = 0;
			foreach ( $div as $i => $c ) {
				$resto[ $i ] ^= self::mul( $c, $fator );
			}
		}
		return $resto;
	}

	/** Matriz de módulos (linhas de 0/1) ou null se o texto não couber (mais de 213 bytes). */
	public static function matriz( $texto ) {
		$texto = (string) $texto;
		$n     = strlen( $texto );
		$v     = 0;
		foreach ( self::BLOCOS as $ver => $b ) {
			$dados = 0;
			foreach ( $b[1] as $g ) {
				$dados += $g[0] * $g[1];
			}
			if ( $n <= $dados - ( $ver < 10 ? 2 : 3 ) ) {
				$v = $ver;
				break;
			}
		}
		if ( ! $v ) {
			return null;
		}
		// 1) dados: modo byte, tamanho, bytes, terminador, preenchimento
		$bits = '0100' . str_pad( decbin( $n ), $v < 10 ? 8 : 16, '0', STR_PAD_LEFT );
		for ( $i = 0; $i < $n; $i++ ) {
			$bits .= str_pad( decbin( ord( $texto[ $i ] ) ), 8, '0', STR_PAD_LEFT );
		}
		$bits .= str_repeat( '0', min( 4, $dados * 8 - strlen( $bits ) ) );
		$bits .= str_repeat( '0', ( 8 - strlen( $bits ) % 8 ) % 8 );
		$cw    = array_map( 'bindec', str_split( $bits, 8 ) );
		for ( $i = 0; count( $cw ) < $dados; $i++ ) {
			$cw[] = $i % 2 ? 0x11 : 0xEC;
		}
		// 2) blocos, correção de erro e intercalação
		$grau = self::BLOCOS[ $v ][0];
		$blocos = array();
		$ecs    = array();
		$pos    = 0;
		foreach ( self::BLOCOS[ $v ][1] as $g ) {
			for ( $k = 0; $k < $g[0]; $k++ ) {
				$bl       = array_slice( $cw, $pos, $g[1] );
				$pos     += $g[1];
				$blocos[] = $bl;
				$ecs[]    = self::correcao( $bl, $grau );
			}
		}
		$final = array();
		$maior = max( array_map( 'count', $blocos ) );
		for ( $i = 0; $i < $maior; $i++ ) {
			foreach ( $blocos as $bl ) {
				if ( isset( $bl[ $i ] ) ) {
					$final[] = $bl[ $i ];
				}
			}
		}
		for ( $i = 0; $i < $grau; $i++ ) {
			foreach ( $ecs as $ec ) {
				$final[] = $ec[ $i ];
			}
		}
		$fluxo = '';
		foreach ( $final as $c ) {
			$fluxo .= str_pad( decbin( $c ), 8, '0', STR_PAD_LEFT );
		}
		// 3) matriz: padrões fixos
		$t = 17 + 4 * $v;
		$m = array_fill( 0, $t, array_fill( 0, $t, 0 ) );
		$r = array_fill( 0, $t, array_fill( 0, $t, false ) );   // reservado (não recebe dado nem máscara)
		$por = function ( $x, $y, $escuro ) use ( &$m, &$r, $t ) {
			if ( $x >= 0 && $y >= 0 && $x < $t && $y < $t ) {
				$m[ $y ][ $x ] = $escuro ? 1 : 0;
				$r[ $y ][ $x ] = true;
			}
		};
		foreach ( array( array( 0, 0 ), array( $t - 7, 0 ), array( 0, $t - 7 ) ) as $c ) {        // localizadores e separadores
			for ( $dy = -1; $dy <= 7; $dy++ ) {
				for ( $dx = -1; $dx <= 7; $dx++ ) {
					$dentro = $dx >= 0 && $dx <= 6 && $dy >= 0 && $dy <= 6;
					$por( $c[0] + $dx, $c[1] + $dy, $dentro && ( 0 === $dx || 6 === $dx || 0 === $dy || 6 === $dy || ( $dx >= 2 && $dx <= 4 && $dy >= 2 && $dy <= 4 ) ) );
				}
			}
		}
		$al = self::ALINHAMENTO[ $v ];
		foreach ( $al as $cy ) {                                                                    // alinhamento
			foreach ( $al as $cx ) {
				if ( ( 6 === $cx && 6 === $cy ) || ( 6 === $cx && $t - 7 === $cy ) || ( $t - 7 === $cx && 6 === $cy ) ) {
					continue;
				}
				for ( $dy = -2; $dy <= 2; $dy++ ) {
					for ( $dx = -2; $dx <= 2; $dx++ ) {
						$por( $cx + $dx, $cy + $dy, 1 !== max( abs( $dx ), abs( $dy ) ) );
					}
				}
			}
		}
		for ( $i = 8; $i < $t - 8; $i++ ) {                                                         // sincronismo
			if ( ! $r[6][ $i ] ) {
				$por( $i, 6, 0 === $i % 2 );
			}
			if ( ! $r[ $i ][6] ) {
				$por( 6, $i, 0 === $i % 2 );
			}
		}
		for ( $i = 0; $i <= 8; $i++ ) {                                                             // área do formato
			if ( ! $r[ $i ][8] ) {
				$por( 8, $i, false );
			}
			if ( ! $r[8][ $i ] ) {
				$por( $i, 8, false );
			}
		}
		for ( $i = 0; $i < 8; $i++ ) {
			$por( $t - 1 - $i, 8, false );
			$por( 8, $t - 1 - $i, false );
		}
		$por( 8, $t - 8, true );                                                                    // módulo escuro
		if ( $v >= 7 ) {                                                                            // informação de versão
			$resto = $v;
			for ( $i = 0; $i < 12; $i++ ) {
				$resto = ( $resto << 1 ) ^ ( ( $resto >> 11 ) * 0x1F25 );
			}
			$vb = ( $v << 12 ) | $resto;
			for ( $i = 0; $i < 18; $i++ ) {
				$bit = ( $vb >> $i ) & 1;
				$a   = $t - 11 + $i % 3;
				$b   = intdiv( $i, 3 );
				$por( $a, $b, $bit );
				$por( $b, $a, $bit );
			}
		}
		// 4) dados em zigue-zague
		$k   = 0;
		$len = strlen( $fluxo );
		$sobe = true;
		for ( $dir = $t - 1; $dir >= 1; $dir -= 2 ) {
			if ( 6 === $dir ) {
				$dir = 5;
			}
			for ( $j = 0; $j < $t; $j++ ) {
				$y = $sobe ? $t - 1 - $j : $j;
				for ( $c = 0; $c < 2; $c++ ) {
					$x = $dir - $c;
					if ( ! $r[ $y ][ $x ] ) {
						$m[ $y ][ $x ] = ( $k < $len && '1' === $fluxo[ $k ] ) ? 1 : 0;
						$k++;
					}
				}
			}
			$sobe = ! $sobe;
		}
		// 5) máscara: testa as 8 e fica com a de menor penalidade
		$melhor = null;
		$menor  = PHP_INT_MAX;
		for ( $mask = 0; $mask < 8; $mask++ ) {
			$q = $m;
			for ( $y = 0; $y < $t; $y++ ) {
				for ( $x = 0; $x < $t; $x++ ) {
					if ( $r[ $y ][ $x ] ) {
						continue;
					}
					switch ( $mask ) {
						case 0: $inv = 0 === ( $x + $y ) % 2; break;
						case 1: $inv = 0 === $y % 2; break;
						case 2: $inv = 0 === $x % 3; break;
						case 3: $inv = 0 === ( $x + $y ) % 3; break;
						case 4: $inv = 0 === ( intdiv( $y, 2 ) + intdiv( $x, 3 ) ) % 2; break;
						case 5: $inv = 0 === ( $x * $y ) % 2 + ( $x * $y ) % 3; break;
						case 6: $inv = 0 === ( ( $x * $y ) % 2 + ( $x * $y ) % 3 ) % 2; break;
						default: $inv = 0 === ( ( $x + $y ) % 2 + ( $x * $y ) % 3 ) % 2;
					}
					if ( $inv ) {
						$q[ $y ][ $x ] ^= 1;
					}
				}
			}
			// formato: nível M (00) + máscara, BCH(15,5), XOR 0x5412
			$resto = $mask;
			for ( $i = 0; $i < 10; $i++ ) {
				$resto = ( $resto << 1 ) ^ ( ( $resto >> 9 ) * 0x537 );
			}
			$fb = ( ( $mask << 10 ) | $resto ) ^ 0x5412;
			$bit = function ( $i ) use ( $fb ) {
				return ( $fb >> $i ) & 1;
			};
			for ( $i = 0; $i <= 5; $i++ ) {
				$q[ $i ][8] = $bit( $i );
			}
			$q[7][8] = $bit( 6 );
			$q[8][8] = $bit( 7 );
			$q[8][7] = $bit( 8 );
			for ( $i = 9; $i < 15; $i++ ) {
				$q[8][ 14 - $i ] = $bit( $i );
			}
			for ( $i = 0; $i < 8; $i++ ) {
				$q[8][ $t - 1 - $i ] = $bit( $i );
			}
			for ( $i = 8; $i < 15; $i++ ) {
				$q[ $t - 15 + $i ][8] = $bit( $i );
			}
			$pen = self::penalidade( $q, $t );
			if ( $pen < $menor ) {
				$menor  = $pen;
				$melhor = $q;
			}
		}
		return $melhor;
	}

	private static function penalidade( array $q, $t ) {
		$p = 0;
		$escuros = 0;
		for ( $y = 0; $y < $t; $y++ ) {
			$linha  = implode( '', $q[ $y ] );
			$coluna = '';
			for ( $x = 0; $x < $t; $x++ ) {
				$coluna  .= $q[ $x ][ $y ];
				$escuros += $q[ $y ][ $x ];
				if ( $x + 1 < $t && $y + 1 < $t && $q[ $y ][ $x ] === $q[ $y ][ $x + 1 ] && $q[ $y ][ $x ] === $q[ $y + 1 ][ $x ] && $q[ $y ][ $x ] === $q[ $y + 1 ][ $x + 1 ] ) {
					$p += 3;
				}
			}
			foreach ( array( $linha, $coluna ) as $s ) {
				if ( preg_match_all( '/0{5,}|1{5,}/', $s, $mm ) ) {
					foreach ( $mm[0] as $seq ) {
						$p += 3 + strlen( $seq ) - 5;
					}
				}
				$p += 40 * ( substr_count( $s, '10111010000' ) + substr_count( $s, '00001011101' ) );
			}
		}
		return $p + 10 * intdiv( (int) abs( $escuros * 100 / ( $t * $t ) - 50 ), 5 );
	}

	/** SVG do QR (margem de 4 módulos, preto no branco), ou '' se o texto não couber. */
	public static function svg( $texto, $lado = 240 ) {
		$m = self::matriz( $texto );
		if ( ! $m ) {
			return '';
		}
		$t = count( $m );
		$d = '';
		foreach ( $m as $y => $linha ) {
			foreach ( $linha as $x => $v ) {
				if ( $v ) {
					$d .= 'M' . ( $x + 4 ) . ' ' . ( $y + 4 ) . 'h1v1h-1z';
				}
			}
		}
		$s = $t + 8;
		return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ' . $s . ' ' . $s . '" width="' . (int) $lado . '" height="' . (int) $lado
			. '" shape-rendering="crispEdges" role="img" aria-label="QR code da chave do 2FA"><rect width="' . $s . '" height="' . $s . '" fill="#fff"/><path d="' . $d . '" fill="#000"/></svg>';
	}
}

/** WP-CLI (só no host, via docker exec): migração do 2FA do AIOS e estado. Nunca imprime segredo. */
if ( defined( 'WP_CLI' ) && WP_CLI ) {
	class WOSO_Guarda_CLI {
		/**
		 * Copia o segredo TOTP e os códigos de emergência do 2FA do AIOS (Simba) para o WP OpenSentinel.
		 * O app autenticador do usuário continua o mesmo. Rodar com o AIOS ATIVO.
		 *
		 * ## OPTIONS
		 * <user_id>
		 * : ID do usuário.
		 * [--forcar]
		 * : Sobrescreve um 2FA do WP OpenSentinel já existente.
		 */
		public function migrar_2fa( $args, $assoc ) {
			global $simba_two_factor_authentication;
			$uid = (int) $args[0];
			if ( ! get_userdata( $uid ) ) {
				WP_CLI::error( 'usuário não existe' );
			}
			if ( WOSO_Guarda::tem_2fa( $uid ) && empty( $assoc['forcar'] ) ) {
				WP_CLI::error( 'o usuário já tem 2FA no WP OpenSentinel (use --forcar)' );
			}
			if ( ! is_object( $simba_two_factor_authentication ) || ! method_exists( $simba_two_factor_authentication, 'get_controller' ) ) {
				WP_CLI::error( 'o 2FA do AIOS não está carregado (o AIOS precisa estar ativo)' );
			}
			if ( 'totp' !== ( get_user_meta( $uid, 'tfa_algorithm_type', true ) ?: 'totp' ) ) {
				WP_CLI::error( 'o 2FA do usuário no AIOS não é TOTP' );
			}
			$enc = get_user_meta( $uid, 'tfa_priv_key_64', true );
			if ( ! $enc || ! get_user_meta( $uid, 'tfa_enable_tfa', true ) ) {
				WP_CLI::error( 'o usuário não tem 2FA ativo no AIOS' );
			}
			$totp  = $simba_two_factor_authentication->get_controller( 'totp' );
			$bruto = trim( $totp->getPrivateKeyPlain( $enc, $uid ), "\x00..\x1F" );
			if ( strlen( $bruto ) < 10 ) {
				WP_CLI::error( 'segredo do AIOS ilegível' );
			}
			// Conferência cruzada: o código atual do AIOS tem de bater com o nosso para o mesmo segredo.
			$do_aios = (string) $totp->generateOTP( $uid, $enc );
			$nosso   = WOSO_Guarda::hotp( $bruto, (int) floor( time() / 30 ) );
			if ( ! hash_equals( $nosso, str_pad( $do_aios, 6, '0', STR_PAD_LEFT ) ) ) {
				WP_CLI::error( 'o código gerado não confere com o do AIOS: migração cancelada, nada gravado' );
			}
			$emerg = array();
			$texto = $totp->get_emergency_codes_as_string( $uid, false );
			foreach ( explode( ',', wp_strip_all_tags( (string) $texto ) ) as $c ) {
				$c = trim( $c );
				if ( preg_match( '/^[A-Za-z0-9]{6,32}$/', $c ) ) {
					$emerg[] = $c;
				}
			}
			$r = WOSO_Guarda::gravar_segredo( $uid, $bruto, $emerg );
			if ( is_wp_error( $r ) ) {
				WP_CLI::error( $r->get_error_message() );
			}
			WP_CLI::success( sprintf( '2FA do usuário %d migrado (código confere com o do AIOS; %d código(s) de emergência).', $uid, count( $emerg ) ) );
		}

		/**
		 * Libera por 30 min o login de um administrador ainda sem 2FA (para ele configurar o primeiro). Só pelo servidor.
		 *
		 * ## OPTIONS
		 * <user_id>
		 * : ID do administrador.
		 */
		public function permitir_sem_2fa( $args ) {
			$uid = (int) $args[0];
			$u   = get_userdata( $uid );
			if ( ! $u || ! user_can( $u, 'manage_options' ) ) {
				WP_CLI::error( 'não é administrador' );
			}
			set_transient( 'woso_guarda_sem2fa_' . $uid, time() + 1800, 1800 );
			WOSO_Guarda::evento( 'admin_sem_2fa_liberado', array( 'uid' => $uid ) );
			WP_CLI::success( "login sem 2FA liberado por 30 min para o usuário $uid (configure o 2FA no perfil)" );
		}

		/** Estado do WP OpenSentinel (sem segredos). */
		public function estado() {
			$admins = get_users( array( 'role' => 'administrator', 'fields' => array( 'ID' ) ) );
			$linhas = array();
			foreach ( $admins as $a ) {
				$linhas[] = array( 'uid' => $a->ID, '2fa' => WOSO_Guarda::tem_2fa( $a->ID ) ? 'sim' : 'não' );
			}
			WP_CLI::line( 'AIOS ativo: ' . ( WOSO_Guarda::aios_ativo() ? 'sim (convivência)' : 'não' ) );
			WP_CLI\Utils\format_items( 'table', $linhas, array( 'uid', '2fa' ) );
		}
	}
}

if ( isset( $_SERVER['REQUEST_METHOD'], $_SERVER['REQUEST_URI'] ) && 'POST' === $_SERVER['REQUEST_METHOD']
	&& preg_match( '#^/wp-json/woso-guarda/v1/csp(?:[/?]|$)#', (string) $_SERVER['REQUEST_URI'] ) ) {
	WOSO_Guarda::csp_cedo();
}

WOSO_Guarda::iniciar();
