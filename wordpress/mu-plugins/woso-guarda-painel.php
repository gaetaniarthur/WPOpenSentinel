<?php
/**
 * Plugin Name: WP OpenSentinel - painel
 * Description: Painel "Segurança" no admin (WP OpenSentinel; docs/manual.md, painel 2.0). Recria a parte de operar e
 *   configurar do AIOS: visão geral com nota de proteção, login, usuários e sessões, bloqueios de IP, firewall,
 *   arquivos e banco, comentários, ferramentas, registros, configurações e a equivalência item a item com o AIOS.
 * Version: 2.0.0
 *
 * Segurança do painel:
 *  - edição travada por padrão: um código 2FA do WP OpenSentinel libera a sessão atual por 10 min (botão "Travar agora");
 *    5 códigos errados travam por 15 min e avisam por e-mail;
 *  - opções do site (PHP) valem na hora; o que mexe no servidor (bloqueios, limites, regras do nginx, sal, portão) é
 *    só um PEDIDO numa fila: o banidor do servidor valida com limites fixos e aplica em até 1 minuto;
 *  - toda mudança fica na auditoria; afrouxar qualquer proteção manda e-mail para os dois destinatários de alerta;
 *  - nada aqui desliga o vigia, aceita mudança de arquivo, troca o endereço secreto ou o modo do login, edita o nginx
 *    livremente ou muda a lista de saída: isso só no servidor. Proteções do nginx aparecem como "sempre ligado".
 */

defined( 'ABSPATH' ) || exit;

final class WOSO_Guarda_Painel {

	const ESTADO  = '/var/log/woso/guarda-estado.json';
	const PEDIDOS = '/var/log/woso/guarda-pedidos.log';
	const CSP_LOG = '/var/log/woso/csp.log';
	const VELHO_S = 300;
	const PAGINA  = 'woso-guarda';

	const LIMITES = array( 'login_tentativas', 'login_janela_min', 'login_ban_max_min', 'n404_limite' );
	const ALERTAS = array( 'alerta_cada_bloqueio', 'sal_semanal' );
	const REGRAS  = array( 'regras_6g', 'post_sem_ua' );

	private static $secoes = array(
		'geral'       => array( 'Visão geral', 'dashboard' ),
		'login'       => array( 'Login', 'lock' ),
		'usuarios'    => array( 'Usuários e sessões', 'admin-users' ),
		'bloqueios'   => array( 'Bloqueios de IP', 'dismiss' ),
		'firewall'    => array( 'Firewall', 'shield-alt' ),
		'arquivos'    => array( 'Arquivos e banco', 'media-code' ),
		'comentarios' => array( 'Comentários', 'admin-comments' ),
		'ferramentas' => array( 'Ferramentas', 'admin-tools' ),
		'registros'   => array( 'Registros', 'list-view' ),
		'config'      => array( 'Configurações', 'admin-settings' ),
		'aios'        => array( 'Equivalência AIOS', 'randomize' ),
	);

	private static $estado   = false;
	private static $liberado = false;

	public static function iniciar() {
		if ( ! is_admin() ) {
			return;
		}
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_post_woso_guarda_painel', array( __CLASS__, 'acao' ) );
		add_action( 'admin_post_woso_guarda_exportar', array( __CLASS__, 'exportar' ) );
	}

	public static function menu() {
		$n     = 0;
		$e     = current_user_can( 'manage_options' ) ? self::estado() : null;
		if ( $e ) {
			$n = (int) self::g( self::g( self::g( $e, 'sentinela', array() ), 'ultima', array() ), 'criticos', 0 );
		}
		$bolha = $n ? ' <span class="awaiting-mod">' . $n . '</span>' : '';
		$hook  = add_menu_page( 'Segurança', 'Segurança' . $bolha, 'manage_options', self::PAGINA, array( __CLASS__, 'pagina' ), 'dashicons-shield', 80 );
		add_action( 'admin_print_styles-' . $hook, array( __CLASS__, 'estilos' ) );
		add_action( 'admin_print_footer_scripts-' . $hook, array( __CLASS__, 'scripts' ) );
		add_action( 'load-' . $hook, function () {
			wp_enqueue_script( 'password-strength-meter' );   // ferramenta de teste de senha (zxcvbn do próprio WordPress)
		} );
	}

	// ------------------------------------------------------------------ dados

	private static function estado() {
		if ( false !== self::$estado ) {
			return self::$estado;
		}
		self::$estado = null;
		if ( is_readable( self::ESTADO ) && filesize( self::ESTADO ) <= 2 * 1024 * 1024 ) {
			$d            = json_decode( (string) file_get_contents( self::ESTADO ), true );
			self::$estado = is_array( $d ) ? $d : null;
		}
		return self::$estado;
	}

	private static function g( $a, $k, $padrao = null ) {
		return ( is_array( $a ) && isset( $a[ $k ] ) ) ? $a[ $k ] : $padrao;
	}

	private static function quando( $ts ) {
		return $ts ? wp_date( 'd/m H:i', (int) $ts ) : '-';
	}

	private static function url( $aba, $args = array() ) {
		return add_query_arg( array_merge( array( 'page' => self::PAGINA, 'tab' => $aba ), $args ), admin_url( 'admin.php' ) );
	}

	private static function selo( $tipo, $texto ) {
		return '<span class="woso-selo woso-' . esc_attr( $tipo ) . '">' . esc_html( $texto ) . '</span>';
	}

	private static function cfg() {
		return (array) self::g( self::estado(), 'config', array() );
	}

	// ------------------------------------------------------------------ ações

	public static function acao() {
		$op  = isset( $_POST['op'] ) ? sanitize_key( wp_unslash( $_POST['op'] ) ) : '';
		$aba = isset( $_POST['aba'] ) ? sanitize_key( wp_unslash( $_POST['aba'] ) ) : 'geral';
		$aba = isset( self::$secoes[ $aba ] ) ? $aba : 'geral';
		check_admin_referer( 'woso_guarda_painel_' . $op );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( 'Sem permissão.', '', array( 'response' => 403 ) );
		}
		$uid   = get_current_user_id();
		$volta = self::url( $aba );
		$ir    = function ( $msg, $extra = array() ) use ( $volta ) {
			wp_safe_redirect( add_query_arg( array_merge( array( 'woso_msg' => $msg ), $extra ), $volta ) );
			exit;
		};
		$freio = 'woso_guarda_painel_freio_' . $uid;
		if ( 'travar' === $op ) {
			WOSO_Guarda::encerrar_confirmacao( $uid );
			WOSO_Guarda::evento( 'painel_travado', array( 'uid' => $uid ) );
			$ir( 'travado' );
		}
		if ( 'desbloquear' === $op ) {
			if ( (int) get_transient( $freio ) >= 5 ) {
				$ir( 'freio' );
			}
			$codigo = isset( $_POST['codigo'] ) ? (string) wp_unslash( $_POST['codigo'] ) : '';
			if ( ! WOSO_Guarda::confirmar_identidade( $uid, $codigo ) ) {
				set_transient( $freio, (int) get_transient( $freio ) + 1, 15 * MINUTE_IN_SECONDS );
				WOSO_Guarda::evento( 'painel_codigo_errado', array( 'uid' => $uid, 'op' => 'desbloquear' ) );
				$ir( 'codigo' );
			}
			WOSO_Guarda::evento( 'painel_liberado', array( 'uid' => $uid ) );
			$ir( 'liberado' );
		}
		if ( ! WOSO_Guarda::identidade_confirmada( $uid ) ) {
			$ir( 'travada' );
		}
		$p = wp_unslash( $_POST );
		switch ( $op ) {
			case 'salvar':
				self::op_salvar( $p, $uid, $ir );
				break;
			case 'banir':
				$ir( self::pedir( 'banir', array( 'ip' => trim( (string) self::g( $p, 'ip', '' ) ), 'horas' => (int) self::g( $p, 'horas', 24 ) ) ) ? 'enviado' : 'erro' );
				break;
			case 'desbanir':
				$ips = array_slice( array_map( 'trim', array_map( 'strval', (array) self::g( $p, 'ips', array() ) ) ), 0, 50 );
				$ir( ( $ips && self::pedir( 'desbanir', array( 'ips' => $ips ) ) ) ? 'enviado' : 'erro' );
				break;
			case 'liberar':
				$ir( self::pedir( 'liberar', array( 'rede' => trim( (string) self::g( $p, 'rede', '' ) ), 'nota' => substr( sanitize_text_field( (string) self::g( $p, 'nota', '' ) ), 0, 60 ) ) ) ? 'enviado' : 'erro' );
				break;
			case 'remover_liberado':
				$ir( self::pedir( 'remover_liberado', array( 'rede' => trim( (string) self::g( $p, 'rede', '' ) ) ) ) ? 'enviado' : 'erro' );
				break;
			case 'girar_sal':
			case 'novo_portao':
			case 'conferir_agora':
				$ir( self::pedir( $op, array() ) ? 'enviado' : 'erro' );
				break;
			case 'encerrar_sessoes':
				$alvo = (int) self::g( $p, 'uid', 0 );
				if ( ! $alvo || ! get_userdata( $alvo ) || ! current_user_can( 'edit_user', $alvo ) ) {
					$ir( 'erro' );
				}
				$m = WP_Session_Tokens::get_instance( $alvo );
				if ( $alvo === $uid ) {
					$m->destroy_others( wp_get_session_token() );
				} else {
					$m->destroy_all();
				}
				WOSO_Guarda::evento( 'sessoes_encerradas', array( 'uid' => $uid, 'alvo' => $alvo ) );
				$ir( 'salvo' );
				break;
			case 'aprovar':
			case 'recusar':
				$alvo = (int) self::g( $p, 'uid', 0 );
				if ( ! $alvo || ! get_user_meta( $alvo, WOSO_Guarda::META_PENDENTE_CADASTRO, true ) || user_can( $alvo, 'edit_posts' ) ) {
					$ir( 'erro' );
				}
				if ( 'aprovar' === $op ) {
					delete_user_meta( $alvo, WOSO_Guarda::META_PENDENTE_CADASTRO );
					WOSO_Guarda::evento( 'cadastro_aprovado', array( 'uid' => $uid, 'alvo' => $alvo ) );
				} else {
					require_once ABSPATH . 'wp-admin/includes/user.php';
					wp_delete_user( $alvo );
					WOSO_Guarda::evento( 'cadastro_recusado', array( 'uid' => $uid, 'alvo' => $alvo ) );
				}
				$ir( 'salvo' );
				break;
			case 'importar':
				self::op_importar( (string) self::g( $p, 'json', '' ), $uid, $ir );
				break;
			case 'padroes':
				WOSO_Guarda::salvar_opcoes( WOSO_Guarda::PADROES, $uid );
				$pad = (array) self::g( self::estado(), 'padrao', array() );
				list( $n, $ok ) = self::pedir_servidor( array_intersect_key( $pad, array_flip( array_merge( self::LIMITES, self::ALERTAS, self::REGRAS, array( 'ua_bloqueados' ) ) ) ) );
				$ir( $ok ? ( $n ? 'enviado' : 'salvo' ) : 'erro' );
				break;
			default:
				$ir( 'erro' );
		}
	}

	/** Salvar um cartão: opções do site (o[...]) valem na hora; as do servidor (s[...]) viram pedidos. */
	private static function op_salvar( $p, $uid, $ir ) {
		$o     = ( isset( $p['o'] ) && is_array( $p['o'] ) ) ? $p['o'] : array();
		$novas = array();
		foreach ( $o as $k => $v ) {
			if ( in_array( $k, array( 'nomes_extras', 'rest_liberados' ), true ) ) {
				$v = preg_split( '/[\r\n,]+/', is_scalar( $v ) ? (string) $v : '', -1, PREG_SPLIT_NO_EMPTY );
			}
			$val = WOSO_Guarda::validar_opcao( (string) $k, $v );
			if ( null === $val ) {
				$ir( 'faixa', array( 'campo' => sanitize_key( (string) $k ) ) );
			}
			$novas[ $k ] = $val;
		}
		$s     = ( isset( $p['s'] ) && is_array( $p['s'] ) ) ? $p['s'] : array();
		$quer  = array();
		$fx    = (array) self::g( self::estado(), 'faixas', array() );
		foreach ( self::LIMITES as $k ) {
			if ( isset( $s[ $k ] ) && '' !== $s[ $k ] ) {
				$v = (int) $s[ $k ];
				$f = (array) self::g( $fx, $k, array() );
				if ( 2 === count( $f ) && ( $v < (int) $f[0] || $v > (int) $f[1] ) ) {
					$ir( 'faixa', array( 'campo' => $k ) );
				}
				$quer[ $k ] = $v;
			}
		}
		foreach ( array_merge( self::ALERTAS, self::REGRAS ) as $k ) {
			if ( isset( $s[ $k ] ) ) {
				$quer[ $k ] = '1' === (string) $s[ $k ];
			}
		}
		if ( isset( $s['ua_bloqueados'] ) ) {
			$quer['ua_bloqueados'] = array_slice( array_values( array_unique( array_filter( array_map( 'trim', preg_split( '/[\r\n,]+/', (string) $s['ua_bloqueados'] ) ) ) ) ), 0, 60 );
		}
		$mudou           = $novas ? WOSO_Guarda::salvar_opcoes( $novas, $uid ) : array();
		list( $n, $ok ) = self::pedir_servidor( $quer );
		$ir( ! $ok ? 'erro' : ( $n ? 'enviado' : ( $mudou ? 'salvo' : 'nada' ) ) );
	}

	/** Pedidos ao servidor só do que mudou em relação ao que ele exporta (limites, alertas, regras). */
	private static function pedir_servidor( array $quer ) {
		$cfg    = self::cfg();
		$grupos = array( 'limites' => self::LIMITES, 'alertas' => self::ALERTAS, 'regras' => array_merge( self::REGRAS, array( 'ua_bloqueados' ) ) );
		$n      = 0;
		$ok     = true;
		foreach ( $grupos as $tipo => $chaves ) {
			$d = array();
			foreach ( $chaves as $k ) {
				if ( array_key_exists( $k, $quer ) && ( ! array_key_exists( $k, $cfg ) || $cfg[ $k ] !== $quer[ $k ] ) ) {
					$d[ $k ] = $quer[ $k ];
				}
			}
			if ( $d ) {
				$ok = self::pedir( $tipo, $d ) && $ok;
				++$n;
			}
		}
		return array( $n, $ok );
	}

	private static function op_importar( $json, $uid, $ir ) {
		$d = strlen( $json ) <= 65536 ? json_decode( $json, true ) : null;
		if ( ! is_array( $d ) || 'woso-guarda-config' !== self::g( $d, 'formato' ) || ! is_array( self::g( $d, 'site' ) ) ) {
			$ir( 'json' );
		}
		$novas = array();
		foreach ( (array) $d['site'] as $k => $v ) {
			if ( ! array_key_exists( $k, WOSO_Guarda::PADROES ) ) {
				continue;
			}
			$val = WOSO_Guarda::validar_opcao( $k, $v );
			if ( null === $val ) {
				$ir( 'faixa', array( 'campo' => sanitize_key( $k ) ) );
			}
			$novas[ $k ] = $val;
		}
		$serv = (array) self::g( $d, 'servidor', array() );
		$quer = array();
		foreach ( self::LIMITES as $k ) {
			if ( isset( $serv[ $k ] ) && is_int( $serv[ $k ] ) ) {
				$quer[ $k ] = $serv[ $k ];
			}
		}
		foreach ( array_merge( self::ALERTAS, self::REGRAS ) as $k ) {
			if ( isset( $serv[ $k ] ) && is_bool( $serv[ $k ] ) ) {
				$quer[ $k ] = $serv[ $k ];
			}
		}
		if ( isset( $serv['ua_bloqueados'] ) && is_array( $serv['ua_bloqueados'] ) ) {
			$quer['ua_bloqueados'] = array_slice( array_values( array_filter( $serv['ua_bloqueados'], 'is_string' ) ), 0, 60 );
		}
		WOSO_Guarda::salvar_opcoes( $novas, $uid );
		list( , $ok ) = self::pedir_servidor( $quer );
		WOSO_Guarda::evento( 'config_importada', array( 'uid' => $uid, 'site' => count( $novas ), 'servidor' => count( $quer ) ) );
		$ir( $ok ? 'importado' : 'erro' );
	}

	/** Baixar a configuração (opções do site e do servidor; sem segredo nenhum). */
	public static function exportar() {
		check_admin_referer( 'woso_guarda_exportar' );
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( 'Sem permissão.', '', array( 'response' => 403 ) );
		}
		$site = array();
		foreach ( array_keys( WOSO_Guarda::PADROES ) as $k ) {
			$site[ $k ] = WOSO_Guarda::opcao( $k );
		}
		$cfg  = self::cfg();
		$serv = array_intersect_key( $cfg, array_flip( array_merge( self::LIMITES, self::ALERTAS, self::REGRAS, array( 'ua_bloqueados' ) ) ) );
		nocache_headers();
		header( 'Content-Type: application/json; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="woso-guarda-config-' . gmdate( 'Ymd-His' ) . '.json"' );
		echo wp_json_encode( array( 'formato' => 'woso-guarda-config', 'versao' => 1, 'gerado' => gmdate( 'c' ), 'site' => $site, 'servidor' => $serv ),
			JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
		exit;
	}

	/** Grava o pedido na fila que o banidor do servidor lê. O servidor valida de novo e decide. */
	private static function pedir( $tipo, $dados ) {
		if ( ! is_file( self::PEDIDOS ) || ! is_writable( self::PEDIDOS ) ) {
			return false;
		}
		$linha = wp_json_encode( array(
			'id'    => bin2hex( random_bytes( 8 ) ),
			't'     => time(),
			'tipo'  => $tipo,
			'dados' => $dados,
			'uid'   => get_current_user_id(),
			'ip'    => WOSO_Guarda::ip(),
		), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE );
		if ( false === $linha || strlen( $linha ) > 4000 ) {
			return false;
		}
		WOSO_Guarda::evento( 'painel_pedido', array( 'uid' => get_current_user_id(), 'tipo' => $tipo ) );
		return false !== file_put_contents( self::PEDIDOS, $linha . "\n", FILE_APPEND | LOCK_EX );
	}

	// ------------------------------------------------------------------ peças de formulário

	private static function abrir( $op, $aba, $classe = '' ) {
		echo '<form method="post" class="woso-form ' . esc_attr( $classe ) . '" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="woso_guarda_painel"><input type="hidden" name="op" value="' . esc_attr( $op ) . '">';
		echo '<input type="hidden" name="aba" value="' . esc_attr( $aba ) . '">';
		wp_nonce_field( 'woso_guarda_painel_' . $op );
		echo '<fieldset' . ( self::$liberado ? '' : ' disabled' ) . '>';
	}

	private static function fechar( $rotulo = 'Salvar', $classe = 'button-primary', $confirmar = '' ) {
		echo '<div class="woso-acoes"><button type="submit" class="button ' . esc_attr( $classe ) . '"'
			. ( '' !== $confirmar ? ' data-confirmar="' . esc_attr( $confirmar ) . '"' : '' ) . '>' . esc_html( $rotulo ) . '</button></div></fieldset></form>';
	}

	/** Botão sozinho (formulário de uma ação, sem campos). */
	private static function botao( $op, $aba, $rotulo, $classe = '', $campos = array(), $confirmar = '' ) {
		echo '<form method="post" class="woso-inline" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="woso_guarda_painel"><input type="hidden" name="op" value="' . esc_attr( $op ) . '">';
		echo '<input type="hidden" name="aba" value="' . esc_attr( $aba ) . '">';
		foreach ( $campos as $k => $v ) {
			echo '<input type="hidden" name="' . esc_attr( $k ) . '" value="' . esc_attr( (string) $v ) . '">';
		}
		wp_nonce_field( 'woso_guarda_painel_' . $op );
		echo '<button type="submit" class="button ' . esc_attr( $classe ) . '"' . ( self::$liberado ? '' : ' disabled' )
			. ( '' !== $confirmar ? ' data-confirmar="' . esc_attr( $confirmar ) . '"' : '' ) . '>' . esc_html( $rotulo ) . '</button></form>';
	}

	private static function cartao( $titulo, $sub = '', $id = '' ) {
		echo '<section class="woso-cartao"' . ( $id ? ' id="' . esc_attr( $id ) . '"' : '' ) . '><header><h2>' . esc_html( $titulo ) . '</h2>'
			. ( '' !== $sub ? '<p>' . wp_kses( $sub, array( 'code' => array(), 'strong' => array(), 'a' => array( 'href' => array() ) ) ) . '</p>' : '' ) . '</header><div class="woso-cartao-corpo">';
	}

	private static function fim_cartao() {
		echo '</div></section>';
	}

	/** Etiquetas de uma linha: onde vale e o nome no AIOS. */
	private static function etiquetas( $onde, $aios ) {
		$h = '';
		if ( 'site' === $onde ) {
			$h .= '<span class="woso-tag woso-tag-site" title="Vale na hora">site</span>';
		} elseif ( 'servidor' === $onde ) {
			$h .= '<span class="woso-tag woso-tag-serv" title="O servidor aplica em até 1 minuto">servidor</span>';
		}
		if ( '' !== $aios ) {
			$h .= '<span class="woso-tag woso-tag-aios" title="Nome no AIOS">AIOS: ' . esc_html( $aios ) . '</span>';
		}
		return $h;
	}

	private static function texto_linha( $id, $rotulo, $desc, $onde, $aios ) {
		echo '<div class="woso-txt"><label for="' . esc_attr( $id ) . '">' . esc_html( $rotulo ) . '</label>'
			. ( '' !== $desc ? '<p>' . wp_kses( $desc, array( 'code' => array(), 'strong' => array(), 'a' => array( 'href' => array() ) ) ) . '</p>' : '' )
			. '<div class="woso-tags">' . self::etiquetas( $onde, $aios ) . '</div></div>';
	}

	/** Chave liga/desliga. $nome: "o[chave]" (site) ou "s[chave]" (servidor). */
	private static function chave( $nome, $ligado, $rotulo, $desc = '', $onde = 'site', $aios = '' ) {
		$id = 'woso-' . preg_replace( '/[^a-z0-9]+/', '-', strtolower( $nome ) );
		echo '<div class="woso-linha">';
		self::texto_linha( $id, $rotulo, $desc, $onde, $aios );
		echo '<div class="woso-ctl"><input type="hidden" name="' . esc_attr( $nome ) . '" value="0"><label class="woso-sw"><input type="checkbox" role="switch" id="' . esc_attr( $id ) . '" name="'
			. esc_attr( $nome ) . '" value="1"' . checked( (bool) $ligado, true, false ) . '><span aria-hidden="true"></span></label></div></div>';
	}

	private static function numero( $nome, $valor, $min, $max, $unidade, $rotulo, $desc = '', $onde = 'site', $aios = '' ) {
		$id = 'woso-' . preg_replace( '/[^a-z0-9]+/', '-', strtolower( $nome ) );
		echo '<div class="woso-linha">';
		self::texto_linha( $id, $rotulo, $desc, $onde, $aios );
		echo '<div class="woso-ctl"><input type="number" class="small-text" id="' . esc_attr( $id ) . '" name="' . esc_attr( $nome ) . '" value="' . esc_attr( (string) $valor )
			. '"' . ( '' !== (string) $min ? ' min="' . esc_attr( (string) $min ) . '"' : '' ) . ( '' !== (string) $max ? ' max="' . esc_attr( (string) $max ) . '"' : '' )
			. '> <span class="woso-un">' . esc_html( $unidade ) . '</span></div></div>';
	}

	private static function area( $nome, $valor, $rotulo, $desc = '', $onde = 'site', $aios = '', $linhas = 4 ) {
		$id = 'woso-' . preg_replace( '/[^a-z0-9]+/', '-', strtolower( $nome ) );
		echo '<div class="woso-linha woso-linha-larga">';
		self::texto_linha( $id, $rotulo, $desc, $onde, $aios );
		echo '<div class="woso-ctl"><textarea id="' . esc_attr( $id ) . '" name="' . esc_attr( $nome ) . '" rows="' . (int) $linhas . '" spellcheck="false">' . esc_textarea( $valor ) . '</textarea></div></div>';
	}

	/** Proteção fixa: mostrada, mas não se desliga pelo painel (fica no nginx ou no servidor). */
	private static function fixa( $rotulo, $desc, $aios = '' ) {
		echo '<div class="woso-linha woso-fixa"><div class="woso-txt"><span class="woso-rot">' . esc_html( $rotulo ) . '</span><p>' . esc_html( $desc ) . '</p><div class="woso-tags">'
			. self::etiquetas( '', $aios ) . '</div></div><div class="woso-ctl"><span class="woso-trava"><span class="dashicons dashicons-lock" aria-hidden="true"></span> sempre ligado</span></div></div>';
	}

	private static function tabela( $cabecalho, $linhas, $vazio = 'Nada por aqui.', $filtro = '' ) {
		if ( ! $linhas ) {
			echo '<p class="woso-vazio">' . esc_html( $vazio ) . '</p>';
			return;
		}
		$id = 'woso-t-' . substr( md5( implode( '|', $cabecalho ) . count( $linhas ) ), 0, 8 );
		if ( $filtro ) {
			echo '<p class="woso-filtro"><input type="search" placeholder="' . esc_attr( $filtro ) . '" data-filtra="' . esc_attr( $id ) . '" aria-label="' . esc_attr( $filtro ) . '"></p>';
		}
		echo '<div class="woso-tabela-rolagem"><table class="woso-tabela" id="' . esc_attr( $id ) . '"><thead><tr>';
		foreach ( $cabecalho as $c ) {
			echo '<th>' . wp_kses( $c, array( 'input' => array( 'type' => array(), 'data-marca' => array(), 'aria-label' => array() ) ) ) . '</th>';
		}
		echo '</tr></thead><tbody>';
		foreach ( $linhas as $l ) {
			echo '<tr>';
			foreach ( $l as $celula ) {
				echo '<td>' . $celula . '</td>'; // phpcs:ignore -- células montadas já escapadas
			}
			echo '</tr>';
		}
		echo '</tbody></table></div>';
	}

	// ------------------------------------------------------------------ página

	public static function pagina() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( 'Sem permissão.', '', array( 'response' => 403 ) );
		}
		$aba            = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'geral'; // phpcs:ignore
		$aba            = isset( self::$secoes[ $aba ] ) ? $aba : 'geral';
		$uid            = get_current_user_id();
		$e              = self::estado();
		self::$liberado = WOSO_Guarda::identidade_confirmada( $uid );
		$idade          = $e ? time() - (int) self::g( $e, 'gerado', 0 ) : null;

		echo '<div class="wrap woso"><div class="woso-topo"><div class="woso-marca"><span class="dashicons dashicons-shield" aria-hidden="true"></span><div><h1>Segurança</h1><p>WP OpenSentinel</p></div></div><div class="woso-topo-estado">';
		echo null === $e ? self::selo( 'ruim', 'servidor sem dados' ) : ( $idade > self::VELHO_S ? self::selo( 'ruim', 'servidor parado há ' . round( $idade / 60 ) . ' min' ) : self::selo( 'bom', 'servidor ativo' ) );
		echo ' ' . ( WOSO_Guarda::aios_ativo() ? self::selo( 'aviso', 'AIOS ainda ativo' ) : self::selo( 'bom', 'login do WP OpenSentinel' ) );
		echo '</div></div><hr class="wp-header-end">';
		self::mensagem();
		self::barra_edicao( $uid );
		echo '<div class="woso-corpo"><nav class="woso-nav" aria-label="Seções">';
		foreach ( self::$secoes as $k => $s ) {
			echo '<a href="' . esc_url( self::url( $k ) ) . '"' . ( $k === $aba ? ' class="ativo" aria-current="page"' : '' ) . '><span class="dashicons dashicons-' . esc_attr( $s[1] ) . '" aria-hidden="true"></span>' . esc_html( $s[0] ) . '</a>';
		}
		echo '</nav><main class="woso-main"><h2 class="woso-titulo-secao">' . esc_html( self::$secoes[ $aba ][0] ) . '</h2>';
		call_user_func( array( __CLASS__, 'secao_' . $aba ), $e );
		echo '</main></div></div>';
	}

	private static function barra_edicao( $uid ) {
		if ( ! WOSO_Guarda::tem_2fa( $uid ) ) {
			echo '<div class="woso-barra woso-barra-ruim"><span class="dashicons dashicons-warning" aria-hidden="true"></span><div><strong>Ative o 2FA para poder alterar qualquer coisa aqui.</strong> '
				. 'Toda mudança no painel pede o código do app autenticador. <a href="' . esc_url( WOSO_Guarda::url_2fa( $uid ) ) . '">Configurar a verificação em duas etapas</a></div></div>';
			return;
		}
		$ate = WOSO_Guarda::confirmada_ate( $uid );
		if ( $ate ) {
			echo '<div class="woso-barra woso-barra-bom" data-ate="' . (int) $ate . '"><span class="dashicons dashicons-unlock" aria-hidden="true"></span><div><strong>Edição liberada</strong> até '
				. esc_html( wp_date( 'H:i', $ate ) ) . ' (<span class="woso-resta"></span>). Depois disso trava sozinha.</div>';
			self::$liberado = true;
			echo '<form method="post" class="woso-inline" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="woso_guarda_painel"><input type="hidden" name="op" value="travar">'
				. '<input type="hidden" name="aba" value="' . esc_attr( isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'geral' ) . '">'; // phpcs:ignore
			wp_nonce_field( 'woso_guarda_painel_travar' );
			echo '<button class="button">Travar agora</button></form></div>';
			return;
		}
		echo '<div class="woso-barra"><span class="dashicons dashicons-lock" aria-hidden="true"></span><div><strong>Edição travada.</strong> Para mudar algo, digite o código do seu app autenticador: libera esta sessão por 10 minutos.</div>';
		echo '<form method="post" class="woso-inline" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '"><input type="hidden" name="action" value="woso_guarda_painel"><input type="hidden" name="op" value="desbloquear">'
			. '<input type="hidden" name="aba" value="' . esc_attr( isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'geral' ) . '">'; // phpcs:ignore
		wp_nonce_field( 'woso_guarda_painel_desbloquear' );
		echo '<input type="text" name="codigo" inputmode="numeric" autocomplete="one-time-code" placeholder="código 2FA" size="10" maxlength="12" required aria-label="Código 2FA"> <button class="button button-primary">Liberar edição</button></form></div>';
	}

	private static function mensagem() {
		$m     = isset( $_GET['woso_msg'] ) ? sanitize_key( wp_unslash( $_GET['woso_msg'] ) ) : ''; // phpcs:ignore
		$campo = isset( $_GET['campo'] ) ? sanitize_key( wp_unslash( $_GET['campo'] ) ) : ''; // phpcs:ignore
		$texto = array(
			'enviado'   => array( 'success', 'Pedido enviado ao servidor: aplica em até 1 minuto (resultado em Registros › Pedidos, e por e-mail).' ),
			'salvo'     => array( 'success', 'Salvo.' ),
			'nada'      => array( 'info', 'Nada mudou.' ),
			'importado' => array( 'success', 'Configuração importada. O que é do servidor foi enviado como pedido (aplica em até 1 minuto).' ),
			'liberado'  => array( 'success', 'Edição liberada por 10 minutos.' ),
			'travado'   => array( 'info', 'Edição travada.' ),
			'travada'   => array( 'error', 'A edição está travada (ou a liberação venceu). Digite o código 2FA na barra acima e repita. Nada foi alterado.' ),
			'codigo'    => array( 'error', 'Código 2FA incorreto. Nada foi alterado.' ),
			'freio'     => array( 'error', 'Muitos códigos errados: edição bloqueada por 15 minutos.' ),
			'faixa'     => array( 'error', 'Valor fora da faixa permitida' . ( $campo ? ' (' . $campo . ')' : '' ) . '. Nada foi alterado.' ),
			'json'      => array( 'error', 'Arquivo de configuração inválido (precisa ser o JSON exportado por este painel). Nada foi alterado.' ),
			'erro'      => array( 'error', 'Não foi possível concluir (fila do servidor indisponível ou dados inválidos).' ),
		);
		if ( isset( $texto[ $m ] ) ) {
			echo '<div class="notice notice-' . esc_attr( $texto[ $m ][0] ) . ' is-dismissible"><p>' . esc_html( $texto[ $m ][1] ) . '</p></div>';
		}
	}

	// ------------------------------------------------------------------ nota de proteção

	/** Itens da nota: [ok, peso, título, o que fazer, seção]. */
	private static function verificacoes( $e ) {
		$idade  = $e ? time() - (int) self::g( $e, 'gerado', 0 ) : PHP_INT_MAX;
		$u      = (array) self::g( self::g( $e, 'sentinela', array() ), 'ultima', array() );
		$admins = get_users( array( 'role' => 'administrator', 'fields' => array( 'ID' ) ) );
		$sem2fa = 0;
		foreach ( $admins as $a ) {
			$sem2fa += WOSO_Guarda::tem_2fa( $a->ID ) ? 0 : 1;
		}
		$login  = (array) self::g( $e, 'login', array() );
		$fx     = (array) self::g( self::g( $e, 'robos', array() ), 'faixas', array() );
		$cfg    = self::cfg();
		$o      = array( 'WOSO_Guarda', 'opcao' );
		return array(
			array( $idade <= self::VELHO_S, 14, 'Vigia do servidor ativo', 'O servidor não exporta dados há mais de 5 min: conferir woso-banidor no servidor.', 'geral' ),
			array( $e && ! (int) self::g( $u, 'criticos', 0 ), 10, 'Nenhum achado crítico do vigia', 'Revisar os achados abertos (arquivos ou banco alterados).', 'arquivos' ),
			array( 0 === $sem2fa, 14, 'Todos os administradores com 2FA', $sem2fa . ' administrador(es) sem 2FA.', 'usuarios' ),
			array( ! WOSO_Guarda::aios_ativo() && 'guarda' === self::g( $login, 'modo' ), 8, 'Login atendido pelo WP OpenSentinel (AIOS desligado)', 'Fase 5: desligar o AIOS e passar o modo do login para guarda no servidor.', 'login' ),
			array( call_user_func( $o, 'ts_login' ) && WOSO_Guarda::turnstile_configurado(), 7, 'Captcha (Turnstile) no login', 'Ligar o Turnstile no login (Login › Captcha).', 'login' ),
			array( (bool) call_user_func( $o, 'isca_login' ), 4, 'Isca (honeypot) no login', 'Ligar a isca no login.', 'login' ),
			array( (bool) call_user_func( $o, 'inexistente_na_hora' ), 4, 'Usuário inexistente bloqueia na hora', 'Ligar em Login › Tentativas.', 'login' ),
			array( WOSO_Guarda::sessao_horas() <= 8, 4, 'Sessão de no máximo 8 horas', 'Reduzir a duração da sessão.', 'login' ),
			array( (bool) call_user_func( $o, 'msg_generica' ), 3, 'Mensagem de erro de login genérica', 'Ligar a mensagem genérica.', 'login' ),
			array( ! empty( $fx ), 6, 'Robôs do Google e do Bing protegidos (SEO)', 'As faixas oficiais ainda não foram baixadas pelo servidor.', 'geral' ),
			array( 'bloquear' === self::g( $login, 'saida' ), 6, 'Lista de saída por plugin bloqueando', 'Está em modo relatório; passar para bloquear no servidor depois de 1 a 2 semanas sem alertas.', 'config' ),
			array( (int) call_user_func( $o, 'senha_min' ) >= 12, 3, 'Senha mínima de 12 caracteres', 'Ligar a senha mínima (Usuários › Senhas).', 'usuarios' ),
			array( (bool) call_user_func( $o, 'app_senhas_off' ), 3, 'Senhas de aplicativo desligadas', 'Desligar as senhas de aplicativo.', 'usuarios' ),
			array( (bool) call_user_func( $o, 'gerador' ), 2, 'Versão do WordPress escondida', 'Ligar "esconder a versão".', 'firewall' ),
			array( 0 === count( self::contas_sem_papel() ), 4, 'Nenhuma conta sem papel', 'Contas sem papel: apagar depois de guardar as evidências.', 'usuarios' ),
			array( ! empty( $cfg['regras_6g'] ), 4, 'Consultas maliciosas barradas no nginx', 'Ligar em Firewall › Regras do nginx.', 'firewall' ),
			array( ! empty( $cfg['post_sem_ua'] ), 2, 'POST sem User-Agent barrado', 'Ligar em Firewall › Regras do nginx.', 'firewall' ),
			array( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT, 2, 'Edição de arquivos pelo painel desligada', 'DISALLOW_FILE_EDIT no wp-config.', 'arquivos' ),
		);
	}

	private static function contas_sem_papel() {
		static $r = null;
		if ( null === $r ) {
			$r = array();
			foreach ( get_users( array( 'number' => 500, 'fields' => 'all' ) ) as $u ) {
				if ( empty( $u->roles ) ) {
					$r[] = $u;
				}
			}
		}
		return $r;
	}

	// ------------------------------------------------------------------ seções

	private static function secao_geral( $e ) {
		$vs    = self::verificacoes( $e );
		$total = 0;
		$tem   = 0;
		foreach ( $vs as $v ) {
			$total += $v[1];
			$tem   += $v[0] ? $v[1] : 0;
		}
		$nota  = (int) round( 100 * $tem / max( 1, $total ) );
		$cor   = $nota >= 85 ? 'bom' : ( $nota >= 65 ? 'aviso' : 'ruim' );
		$circ  = 2 * M_PI * 52;
		$u     = (array) self::g( self::g( $e, 'sentinela', array() ), 'ultima', array() );
		$b     = (array) self::g( $e, 'banidor', array() );
		$rb    = (array) self::g( $e, 'robos', array() );
		$fx    = (array) self::g( $rb, 'faixas', array() );
		echo '<div class="woso-heroi"><div class="woso-anel woso-' . esc_attr( $cor ) . '"><svg viewBox="0 0 120 120" aria-hidden="true"><circle cx="60" cy="60" r="52" class="fundo"/><circle cx="60" cy="60" r="52" class="valor" stroke-dasharray="'
			. esc_attr( round( $circ * $nota / 100, 1 ) . ' ' . round( $circ, 1 ) ) . '"/></svg><div><strong>' . $nota . '</strong><span>de 100</span></div></div>';
		echo '<div class="woso-heroi-txt"><h3>Nota de proteção</h3><p>' . esc_html( $nota >= 85 ? 'Proteção forte.' : ( $nota >= 65 ? 'Boa base, com pontos a fechar.' : 'Há proteções importantes desligadas.' ) )
			. ' Conta ' . count( $vs ) . ' verificações com pesos (2FA, vigia e login pesam mais).</p></div></div>';

		echo '<div class="woso-grade">';
		$cards = array(
			array( 'Bloqueios agora', (int) self::g( $b, 'ativos', 0 ), 'IPs bloqueados no nginx', 'bloqueios' ),
			array( 'Arquivos vigiados', number_format_i18n( (int) self::g( $u, 'arquivos', 0 ) ), 'última conferência ' . self::quando( self::g( $u, 'rodada', 0 ) ), 'arquivos' ),
			array( 'Achados críticos', (int) self::g( $u, 'criticos', 0 ), (int) self::g( $u, 'avisos', 0 ) . ' aviso(s)', 'arquivos' ),
			array( 'Robôs de busca', $fx ? 'protegidos' : '-', $fx ? (int) self::g( $fx, 'google', 0 ) . ' faixas do Google, ' . (int) self::g( $fx, 'bing', 0 ) . ' do Bing' : 'faixas ainda não baixadas', 'firewall' ),
			array( 'Sessão', WOSO_Guarda::sessao_horas() . ' h', 'tempo máximo logado', 'login' ),
			array( 'Sal das sessões', self::quando( self::g( $e, 'sal_girado', 0 ) ), 'última troca', 'config' ),
		);
		foreach ( $cards as $c ) {
			echo '<a class="woso-num" href="' . esc_url( self::url( $c[3] ) ) . '"><span>' . esc_html( $c[0] ) . '</span><strong>' . esc_html( (string) $c[1] ) . '</strong><small>' . esc_html( $c[2] ) . '</small></a>';
		}
		echo '</div>';

		$faltam = array_filter( $vs, function ( $v ) {
			return ! $v[0];
		} );
		usort( $faltam, function ( $a, $b ) {
			return $b[1] - $a[1];
		} );
		self::cartao( 'Recomendações', $faltam ? 'Em ordem de importância. Cada item leva à seção onde se resolve.' : '' );
		if ( ! $faltam ) {
			echo '<p class="woso-vazio">Tudo em ordem.</p>';
		}
		echo '<ul class="woso-lista-ok">';
		foreach ( $faltam as $v ) {
			echo '<li class="falta"><span class="dashicons dashicons-warning" aria-hidden="true"></span><div><strong>' . esc_html( $v[2] ) . '</strong><p>' . esc_html( $v[3] ) . '</p></div><a class="button button-small" href="' . esc_url( self::url( $v[4] ) ) . '">Abrir</a></li>';
		}
		foreach ( $vs as $v ) {
			if ( $v[0] ) {
				echo '<li class="ok"><span class="dashicons dashicons-yes-alt" aria-hidden="true"></span><div><strong>' . esc_html( $v[2] ) . '</strong></div></li>';
			}
		}
		echo '</ul>';
		self::fim_cartao();

		self::achados( $e );
		self::cartao( 'Últimos eventos', 'O registro completo fica em Registros.' );
		self::tabela_eventos( array_slice( (array) self::g( $e, 'eventos', array() ), 0, 8 ), false );
		self::fim_cartao();
	}

	private static function achados( $e ) {
		$ac = $e ? (array) self::g( self::g( $e, 'sentinela', array() ), 'achados', array() ) : array();
		if ( ! $ac ) {
			return;
		}
		self::cartao( 'Achados abertos do vigia', 'Arquivo ou banco mudou. Aceitar uma mudança só no servidor (<code>woso-sentinela --aceitar</code>), nunca por aqui: quem invade o site não consegue esconder o rastro.' );
		$l = array();
		foreach ( $ac as $x ) {
			$sev = (string) self::g( $x, 'sev', '' );
			$l[] = array( self::selo( 'CRITICO' === $sev ? 'ruim' : 'aviso', $sev ), esc_html( self::quando( self::g( $x, 'desde', 0 ) ) ), '<code>' . esc_html( (string) self::g( $x, 'alvo', '' ) ) . '</code>', esc_html( (string) self::g( $x, 'desc', '' ) ) );
		}
		self::tabela( array( 'Gravidade', 'Desde', 'Onde', 'O quê' ), $l );
		self::fim_cartao();
	}

	private static function secao_login( $e ) {
		$cfg   = self::cfg();
		$fx    = (array) self::g( $e, 'faixas', array() );
		$login = (array) self::g( $e, 'login', array() );
		$slug  = (string) self::g( $login, 'slug', '' );
		$aios  = WOSO_Guarda::aios_ativo();

		self::cartao( 'Endereço secreto do login', 'O <code>/wp-login.php</code> responde 404 a quem não passou pelo endereço secreto: o nginx barra antes do PHP.' );
		echo '<div class="woso-linha"><div class="woso-txt"><span class="woso-rot">Endereço</span><p>' . ( '' !== $slug
			? '<code class="woso-segredo" data-segredo="' . esc_attr( home_url( '/' . $slug ) ) . '">' . esc_html( home_url( '/' ) ) . '••••••••</code> <button type="button" class="button button-small" data-mostra>Mostrar</button> <button type="button" class="button button-small" data-copia>Copiar</button>'
			: 'sem dados do servidor' ) . '</p><div class="woso-tags">' . self::etiquetas( 'servidor', 'Renomear a página de login' ) . '</div></div><div class="woso-ctl">'
			. ( 'guarda' === self::g( $login, 'modo' ) ? self::selo( 'bom', 'nginx (WP OpenSentinel)' ) : self::selo( 'aviso', 'AIOS (convivência)' ) ) . '</div></div>';
		echo '<div class="woso-linha"><div class="woso-txt"><span class="woso-rot">Cookie do portão</span><p>Quem passou pelo endereço secreto recebe um cookie. Trocar o valor obriga todos a passar pelo endereço de novo (útil se um navegador foi perdido).</p><div class="woso-tags">'
			. self::etiquetas( 'servidor', 'Brute force por cookie' ) . '</div></div><div class="woso-ctl">';
		self::botao( 'novo_portao', 'login', 'Trocar o cookie', '', array(), 'Trocar o cookie do portão? Quem já entrou continua logado; para chegar ao login de novo, use o endereço secreto.' );
		echo '</div></div><p class="woso-nota">Mudar o endereço em si só no servidor (<code>woso-guarda-segredos</code>): quem roubar uma sessão de admin não consegue mover a porta.</p>';
		self::fim_cartao();

		if ( $aios ) {
			echo '<div class="woso-barra woso-barra-aviso"><span class="dashicons dashicons-info" aria-hidden="true"></span><div>O AIOS ainda está ativo: o captcha, a isca do login e o 2FA da tela de login são os dele até a fase 5. O que você ajustar aqui fica gravado e passa a valer quando o AIOS sair.</div></div>';
		}

		self::cartao( 'Tentativas e bloqueio', 'O servidor conta as tentativas pelo log do nginx e bloqueia no nginx, antes do PHP. O bloqueio começa em 10 min e dobra a cada reincidência em 24 h.' );
		self::abrir( 'salvar', 'login' );
		$r = function ( $k ) use ( $fx ) {
			$f = (array) self::g( $fx, $k, array( '', '' ) );
			return array( self::g( $f, 0, '' ), self::g( $f, 1, '' ) );
		};
		list( $a, $b ) = $r( 'login_tentativas' );
		self::numero( 's[login_tentativas]', self::g( $cfg, 'login_tentativas', '' ), $a, $b, 'tentativas', 'Tentativas erradas antes de bloquear', "Permitido: $a a $b.", 'servidor', 'Max login attempts' );
		list( $a, $b ) = $r( 'login_janela_min' );
		self::numero( 's[login_janela_min]', self::g( $cfg, 'login_janela_min', '' ), $a, $b, 'min', 'Janela das tentativas', "Permitido: $a a $b min.", 'servidor', 'Login retry time period' );
		list( $a, $b ) = $r( 'login_ban_max_min' );
		self::numero( 's[login_ban_max_min]', self::g( $cfg, 'login_ban_max_min', '' ), $a, $b, 'min', 'Bloqueio máximo por login', "Permitido: $a a $b min.", 'servidor', 'Maximum lockout time length' );
		self::chave( 'o[inexistente_na_hora]', WOSO_Guarda::opcao( 'inexistente_na_hora' ), 'Usuário que não existe bloqueia na hora', 'Quem tenta entrar com um nome que não existe no site é robô: bloqueio sem esperar as tentativas.', 'site', 'Instantly lockout invalid usernames' );
		self::area( 'o[nomes_extras]', implode( "\n", (array) WOSO_Guarda::opcao( 'nomes_extras' ) ), 'Nomes de usuário proibidos', 'Tentativa com estes nomes bloqueia o IP na hora. Um por linha. Já fixos: <code>' . esc_html( implode( ', ', WOSO_Guarda::NOMES_PROIBIDOS ) ) . '</code>.', 'site', 'Instantly lockout specific usernames', 3 );
		self::fechar();
		self::fim_cartao();

		self::cartao( 'Captcha (Cloudflare Turnstile)', 'Verificação invisível na maioria das vezes. Se a Cloudflare cair, o login segue (senha e 2FA continuam valendo). ' . ( WOSO_Guarda::turnstile_configurado() ? 'Chaves configuradas no servidor.' : '<strong>Chaves do Turnstile não configuradas no servidor: as chaves abaixo não têm efeito.</strong>' ) );
		self::abrir( 'salvar', 'login' );
		self::chave( 'o[ts_login]', WOSO_Guarda::opcao( 'ts_login' ), 'Na tela de login', '', 'site', 'Enable CAPTCHA on login page' );
		self::chave( 'o[ts_senha]', WOSO_Guarda::opcao( 'ts_senha' ), 'No "esqueci a senha"', '', 'site', 'Enable CAPTCHA on lost password page' );
		self::chave( 'o[ts_cadastro]', WOSO_Guarda::opcao( 'ts_cadastro' ), 'No cadastro', get_option( 'users_can_register' ) ? '' : 'O cadastro público está fechado no site; vale se for aberto.', 'site', 'Enable CAPTCHA on registration page' );
		self::fechar();
		self::fim_cartao();

		self::cartao( 'Isca (honeypot)', 'Campo escondido que gente não vê e robô preenche: quem preenche é bloqueado na hora.' );
		self::abrir( 'salvar', 'login' );
		self::chave( 'o[isca_login]', WOSO_Guarda::opcao( 'isca_login' ), 'No login', '', 'site', 'Enable honeypot on login page' );
		self::chave( 'o[isca_senha]', WOSO_Guarda::opcao( 'isca_senha' ), 'No "esqueci a senha"', '', 'site' );
		self::chave( 'o[isca_cadastro]', WOSO_Guarda::opcao( 'isca_cadastro' ), 'No cadastro', '', 'site', 'Enable honeypot on registration page' );
		self::fechar();
		self::fim_cartao();

		self::cartao( 'Mensagem de erro e sessão' );
		self::abrir( 'salvar', 'login' );
		self::chave( 'o[msg_generica]', WOSO_Guarda::opcao( 'msg_generica' ), 'Mensagem de erro genérica', 'O login não diz se o usuário existe ou se a senha está errada.', 'site', 'Generic login error message' );
		self::numero( 'o[sessao_horas]', WOSO_Guarda::sessao_horas(), 1, 12, 'horas', 'Sair sozinho depois de', 'A sessão expira no servidor (1 a 12 h; padrão 4). Aumentar avisa os dois destinatários.', 'site', 'Force logout' );
		self::fechar();
		self::fim_cartao();
	}

	private static function secao_usuarios( $e ) {
		self::cartao( 'Verificação em duas etapas (2FA)', 'Administrador sem 2FA não entra. Cada um configura o seu; quem administra pode desligar o de outro.' );
		$l = array();
		foreach ( get_users( array( 'role__in' => array( 'administrator', 'editor', 'author' ), 'fields' => array( 'ID', 'display_name', 'user_login' ) ) ) as $u ) {
			$tem = WOSO_Guarda::tem_2fa( $u->ID );
			$us  = get_userdata( $u->ID );
			$l[] = array( esc_html( $u->display_name ) . '<br><small>' . esc_html( $u->user_login ) . ' · usuário ' . (int) $u->ID . '</small>', esc_html( implode( ', ', $us ? $us->roles : array() ) ),
				self::selo( $tem ? 'bom' : 'ruim', $tem ? 'com 2FA' : 'sem 2FA' ), '<a class="button button-small" href="' . esc_url( WOSO_Guarda::url_2fa( $u->ID ) ) . '">Gerenciar</a>' );
		}
		self::tabela( array( 'Usuário', 'Papel', '2FA', '' ), $l );
		self::fim_cartao();

		self::cartao( 'Sessões ativas', 'Quem está logado agora, de onde e até quando. Encerrar derruba todas as sessões daquela pessoa (as suas: todas menos esta).' );
		$l = array();
		foreach ( get_users( array( 'meta_key' => 'session_tokens', 'number' => 100, 'fields' => array( 'ID', 'display_name' ) ) ) as $u ) { // phpcs:ignore
			$sess = WP_Session_Tokens::get_instance( $u->ID )->get_all();
			if ( ! $sess ) {
				continue;
			}
			$det = array();
			foreach ( array_slice( $sess, 0, 5 ) as $s ) {
				$det[] = '<code>' . esc_html( (string) self::g( $s, 'ip', '?' ) ) . '</code> desde ' . esc_html( self::quando( self::g( $s, 'login', 0 ) ) ) . ', expira ' . esc_html( self::quando( self::g( $s, 'expiration', 0 ) ) )
					. '<br><small>' . esc_html( substr( (string) self::g( $s, 'ua', '' ), 0, 90 ) ) . '</small>';
			}
			ob_start();
			self::botao( 'encerrar_sessoes', 'usuarios', get_current_user_id() === (int) $u->ID ? 'Encerrar as outras' : 'Encerrar', 'button-small', array( 'uid' => (int) $u->ID ), 'Encerrar as sessões deste usuário?' );
			$l[] = array( esc_html( $u->display_name ), (int) count( $sess ), implode( '<hr>', $det ), ob_get_clean() );
		}
		self::tabela( array( 'Usuário', 'Sessões', 'Onde e quando', '' ), $l, 'Ninguém logado.' );
		self::fim_cartao();

		self::cartao( 'Contas que merecem atenção' );
		$l = array();
		foreach ( get_users( array( 'number' => 500, 'fields' => 'all' ) ) as $u ) {
			$motivos = array();
			if ( in_array( strtolower( $u->user_login ), WOSO_Guarda::nomes_proibidos(), true ) ) {
				$motivos[] = 'nome de usuário óbvio (' . $u->user_login . ')';
			}
			if ( in_array( 'administrator', (array) $u->roles, true ) && strtolower( $u->display_name ) === strtolower( $u->user_login ) ) {
				$motivos[] = 'nome exibido igual ao login (entrega o login)';
			}
			if ( in_array( 'administrator', (array) $u->roles, true ) && strtotime( $u->user_registered . ' UTC' ) > time() - 30 * DAY_IN_SECONDS ) {
				$motivos[] = 'administrador criado nos últimos 30 dias';
			}
			if ( empty( $u->roles ) ) {
				$motivos[] = 'sem papel (não entra em lugar nenhum)';
			}
			if ( $motivos ) {
				$l[] = array( esc_html( $u->user_login ) . ' <small>(usuário ' . (int) $u->ID . ')</small>', esc_html( self::quando( strtotime( $u->user_registered . ' UTC' ) ) ), esc_html( implode( '; ', $motivos ) ),
					'<a class="button button-small" href="' . esc_url( get_edit_user_link( $u->ID ) ) . '">Abrir</a>' );
			}
		}
		self::tabela( array( 'Conta', 'Criada', 'Por quê', '' ), $l, 'Nenhuma conta suspeita.', $l ? 'Filtrar contas' : '' );
		self::fim_cartao();

		self::cartao( 'Senhas e cadastro' );
		self::abrir( 'salvar', 'usuarios' );
		self::numero( 'o[senha_min]', WOSO_Guarda::opcao( 'senha_min' ), 0, 64, 'caracteres', 'Senha mínima', 'Vale ao trocar a senha no perfil e na redefinição: tamanho mínimo, sem conter o login, sem repetir caracteres demais. 0 = regra do WordPress; 8 a 64.', 'site', 'Enforce strong passwords' );
		self::chave( 'o[app_senhas_off]', WOSO_Guarda::opcao( 'app_senhas_off' ), 'Desligar as senhas de aplicativo', 'Senhas de aplicativo entram na REST e no XML-RPC sem 2FA.', 'site', 'Disable application password' );
		self::chave( 'o[aprovacao_manual]', WOSO_Guarda::opcao( 'aprovacao_manual' ), 'Cadastro novo precisa de aprovação', get_option( 'users_can_register' ) ? 'Quem se cadastra só entra depois de aprovado aqui.' : 'O cadastro público está fechado no site (Configurações › Geral); vale se for aberto.', 'site', 'Manual registration approval' );
		self::fechar();
		$pend = get_users( array( 'meta_key' => WOSO_Guarda::META_PENDENTE_CADASTRO, 'number' => 100, 'fields' => 'all' ) ); // phpcs:ignore
		if ( $pend ) {
			$l = array();
			foreach ( $pend as $u ) {
				ob_start();
				self::botao( 'aprovar', 'usuarios', 'Aprovar', 'button-small button-primary', array( 'uid' => (int) $u->ID ) );
				self::botao( 'recusar', 'usuarios', 'Recusar e apagar', 'button-small', array( 'uid' => (int) $u->ID ), 'Apagar este cadastro? Não dá para desfazer.' );
				$l[] = array( esc_html( $u->user_login ), esc_html( $u->user_email ), esc_html( self::quando( strtotime( $u->user_registered . ' UTC' ) ) ), ob_get_clean() );
			}
			echo '<h3>Cadastros esperando aprovação</h3>';
			self::tabela( array( 'Login', 'E-mail', 'Quando', '' ), $l );
		}
		self::fim_cartao();
	}

	private static function secao_bloqueios( $e ) {
		$b   = (array) self::g( $e, 'banidor', array() );
		$cfg = self::cfg();
		$fx  = (array) self::g( $e, 'faixas', array() );
		$sub = (int) self::g( $b, 'ativos', 0 ) . ' IP(s) bloqueados no nginx';
		foreach ( (array) self::g( $b, 'por_tipo', array() ) as $t => $n ) {
			$sub .= ' · ' . esc_html( (string) $t ) . ': ' . (int) $n;
		}
		self::cartao( 'Bloqueados agora', $sub . '. Robôs do Google e do Bing (faixas oficiais), Cloudflare, o servidor e os liberados nunca são bloqueados.' );
		$rec = (array) self::g( $b, 'recentes', array() );
		if ( $rec ) {
			self::abrir( 'desbanir', 'bloqueios', 'woso-form-tabela' );
			$l = array();
			foreach ( $rec as $x ) {
				$ip  = (string) self::g( $x, 'ip', '' );
				$l[] = array( '<input type="checkbox" name="ips[]" value="' . esc_attr( $ip ) . '" aria-label="Marcar ' . esc_attr( $ip ) . '">', '<code>' . esc_html( $ip ) . '</code>', esc_html( (string) self::g( $x, 'tipo', '' ) ),
					esc_html( (string) self::g( $x, 'motivo', '' ) ), esc_html( self::quando( self::g( $x, 'desde', 0 ) ) ), esc_html( self::quando( self::g( $x, 'ate', 0 ) ) ) );
			}
			self::tabela( array( '<input type="checkbox" data-marca aria-label="Marcar todos">', 'IP', 'Tipo', 'Motivo', 'Desde', 'Até' ), $l, '', 'Filtrar por IP ou motivo' );
			echo '<p class="woso-nota">Mostrando os ' . count( $rec ) . ' mais recentes.</p>';
			self::fechar( 'Desbloquear os marcados', 'button-secondary' );
		} else {
			echo '<p class="woso-vazio">Ninguém bloqueado.</p>';
		}
		self::fim_cartao();

		self::cartao( 'Bloquear um IP', 'Para IP visto fazendo algo errado. Até 30 dias; o servidor recusa IP protegido.' );
		self::abrir( 'banir', 'bloqueios', 'woso-form-linha' );
		echo '<label>IP <input type="text" name="ip" required size="30" placeholder="203.0.113.10 ou 2001:db8::1"></label> <label>por <input type="number" name="horas" value="24" min="1" max="720" class="small-text"> horas</label>';
		self::fechar( 'Bloquear', 'button-secondary' );
		self::fim_cartao();

		$lib = (array) self::g( $e, 'liberados', array() );
		self::cartao( 'Liberados (nunca bloqueados)', count( $lib ) . ' de ' . (int) self::g( $e, 'max_liberados', 20 ) . '. IP ou faixa até /24 (IPv4) ou /48 (IPv6). Redes privadas já são liberadas.' );
		$l = array();
		foreach ( $lib as $x ) {
			ob_start();
			self::botao( 'remover_liberado', 'bloqueios', 'Remover', 'button-small', array( 'rede' => (string) self::g( $x, 'rede', '' ) ) );
			$l[] = array( '<code>' . esc_html( (string) self::g( $x, 'rede', '' ) ) . '</code>', esc_html( (string) self::g( $x, 'nota', '' ) ), ob_get_clean() );
		}
		self::tabela( array( 'Rede', 'Nota', '' ), $l, 'Nenhum liberado.' );
		self::abrir( 'liberar', 'bloqueios', 'woso-form-linha' );
		echo '<label>IP ou faixa <input type="text" name="rede" value="' . esc_attr( WOSO_Guarda::ip() ) . '" size="30" required></label> <label>nota <input type="text" name="nota" placeholder="ex.: escritório" size="22" maxlength="60"></label>';
		self::fechar( 'Liberar', 'button-secondary' );
		echo '<p class="woso-nota">Preenchido com o seu IP atual. Liberar avisa os dois destinatários de alerta.</p>';
		self::fim_cartao();

		self::cartao( 'Páginas inexistentes (404)', 'Varredura atrás de arquivos vulneráveis gera muitos 404. Imagens, CSS e JS quebrados não contam. Reincidente vai subindo até 30 dias (5 bloqueios em 7 dias).' );
		self::abrir( 'salvar', 'bloqueios' );
		$f = (array) self::g( $fx, 'n404_limite', array( '', '' ) );
		self::numero( 's[n404_limite]', self::g( $cfg, 'n404_limite', '' ), self::g( $f, 0, '' ), self::g( $f, 1, '' ), 'em 10 min', 'Respostas 404/403 antes de bloquear', 'Permitido: ' . self::g( $f, 0, '' ) . ' a ' . self::g( $f, 1, '' ) . '.', 'servidor', '404 detection / Smart 404' );
		self::fechar();
		echo '<p class="woso-nota">Os 404 mais recentes ficam em <a href="' . esc_url( self::url( 'registros' ) ) . '#woso-404">Registros</a>.</p>';
		self::fim_cartao();
	}

	private static function secao_firewall( $e ) {
		$cfg = self::cfg();
		self::cartao( 'Regras do nginx', 'Barram antes do PHP (custo zero para o site). Nunca valem para as faixas oficiais do Google e do Bing. Cada bloqueio conta para o bloqueio por varredura.' );
		self::abrir( 'salvar', 'firewall' );
		self::chave( 's[regras_6g]', ! empty( $cfg['regras_6g'] ), 'Barrar consultas maliciosas conhecidas', 'Lista curta inspirada no 6G: byte nulo, subir pasta (<code>../</code>), <code>/etc/passwd</code>, funções do PHP na URL, SQL injection (<code>union select</code>), <code>&lt;script</code>, superglobais e log4j. Fora do <code>/wp-admin/</code>.', 'servidor', '6G firewall / Bad query strings / Advanced character filter' );
		self::chave( 's[post_sem_ua]', ! empty( $cfg['post_sem_ua'] ), 'Barrar POST sem User-Agent', 'Navegador sempre manda User-Agent; robô simples não.', 'servidor', 'Ban POST requests that have a blank user-agent and referer' );
		self::area( 's[ua_bloqueados]', implode( "\n", (array) self::g( $cfg, 'ua_bloqueados', array() ) ), 'User-Agents barrados', 'Um trecho por linha (3 a 40 letras, números, espaço ou <code>. _ / + -</code>), sem diferenciar maiúsculas. Até ' . (int) self::g( $e, 'max_ua', 50 ) . '. O servidor recusa trecho comum demais (que barraria navegador ou robô de busca). Exemplos: <code>sqlmap</code>, <code>Nikto</code>, <code>masscan</code>.', 'servidor', 'Block user-agents', 5 );
		self::fechar();
		self::fim_cartao();

		self::cartao( 'API REST', 'A REST do WordPress responde a qualquer um por padrão. A lista de usuários já é sempre fechada.' );
		self::abrir( 'salvar', 'firewall' );
		self::chave( 'o[rest_anonimo]', WOSO_Guarda::opcao( 'rest_anonimo' ), 'REST só para quem está logado', 'Visitante recebe 401, menos nos namespaces liberados abaixo. O editor do Elementor e o Rank Math usam a REST logados: não são afetados.', 'site', 'Disallow unauthorized REST requests' );
		self::area( 'o[rest_liberados]', implode( "\n", (array) WOSO_Guarda::opcao( 'rest_liberados' ) ), 'Namespaces liberados para visitantes', 'Primeira parte do caminho depois de <code>/wp-json/</code>, um por linha (ex.: <code>oembed</code>, <code>contact-form-7</code>). <code>woso-guarda</code> é o coletor de CSP. Liberar avisa os dois destinatários.', 'site', '', 3 );
		self::fechar();
		self::fim_cartao();

		self::cartao( 'Conteúdo e visitantes', 'Páginas no cache do site (até 10 h) só mudam quando o cache renova.' );
		self::abrir( 'salvar', 'firewall' );
		self::chave( 'o[gerador]', WOSO_Guarda::opcao( 'gerador' ), 'Esconder a versão do WordPress', 'Tira o meta generator do HTML (robô procura versão vulnerável assim).', 'site', 'Remove WP generator meta info' );
		self::chave( 'o[feeds_off]', WOSO_Guarda::opcao( 'feeds_off' ), 'Desligar RSS e Atom', 'Os endereços de feed mandam para a página inicial (301). O sitemap não é afetado.', 'site', 'Disable RSS and ATOM feeds' );
		self::chave( 'o[copia_off]', WOSO_Guarda::opcao( 'copia_off' ), 'Proteção contra cópia', 'Desliga botão direito, seleção e copiar para visitantes. Só atrapalha quem copia à mão; não impede robô.', 'site', 'Copy protection' );
		self::chave( 'o[manutencao]', WOSO_Guarda::opcao( 'manutencao' ), 'Modo manutenção', 'Visitante recebe 503 com "volte em 1 hora" (o certo para o Google). Quem edita o site continua vendo tudo; o robots.txt segue no ar.', 'site', 'Visitor lockout' );
		self::area( 'o[manutencao_msg]', (string) WOSO_Guarda::opcao( 'manutencao_msg' ), 'Mensagem da manutenção', 'Opcional, até 500 caracteres.', 'site', '', 2 );
		self::fechar();
		self::fim_cartao();

		self::cartao( 'Sempre ligado no servidor', 'Ficam no nginx ou no servidor, fora do alcance do PHP e deste painel: um invasor com sessão de admin não consegue desligar.' );
		$fixas = array(
			array( 'XML-RPC fechado', 'O /xmlrpc.php responde 403 (pingback e força bruta pelo XML-RPC).', 'XML-RPC pingback protection' ),
			array( 'Enumeração de usuários', '?author=, /wp-json/wp/v2/users e rest_route de usuários respondem 404 para visitantes.', 'Disable users enumeration' ),
			array( 'Robôs de busca verificados', 'Quem se diz Googlebot ou Bingbot é conferido por DNS; as faixas oficiais nunca são bloqueadas.', 'Block fake Googlebots' ),
			array( 'Arquivos ocultos e sensíveis', '.git, .env, wp-config*, backups (.sql, .bak, .zip fora de uploads), .log e debug.log negados.', 'Block access to debug log file' ),
			array( 'readme, license e changelog', 'De core, plugins e temas: robô procura versão vulnerável assim.', 'Prevent access to default WP files' ),
			array( 'PHP só nos pontos de entrada', 'Nenhum .php em uploads, wp-content ou pastas da raiz executa direto.', 'Basic firewall' ),
			array( 'Listagem de pastas', 'O nginx não lista o conteúdo de pastas.', 'Disable index views' ),
			array( 'Site dentro de frame de outro site', 'X-Frame-Options SAMEORIGIN em todas as respostas (o Elementor usa frame do próprio site).', 'Prevent site display inside a frame' ),
			array( 'Cabeçalhos de segurança', 'nosniff, Referrer-Policy e Permissions-Policy; CSP em modo relatório.', '' ),
			array( 'TRACE e TRACK', 'O nginx não aceita estes métodos.', 'Disable trace and track' ),
			array( 'Limite de requisições', 'Login, buscas e consultas com parâmetros têm limite por IP no nginx.', '' ),
			array( 'WP-Cron e instalador', '/wp-cron.php e install.php fechados (o cron roda no servidor).', '' ),
			array( 'Rotas de IA e MCP', 'Fechadas para todos (também pelo ?rest_route=).', '' ),
			array( 'Conta sem papel não age', 'Usuário sem papel não conta como logado em lugar nenhum.', '' ),
		);
		foreach ( $fixas as $f ) {
			self::fixa( $f[0], $f[1], $f[2] );
		}
		self::fim_cartao();
	}

	private static function secao_arquivos( $e ) {
		$u = (array) self::g( self::g( $e, 'sentinela', array() ), 'ultima', array() );
		self::cartao( 'Vigia de arquivos e banco', 'Roda no servidor a cada 5 min: arquivos do site (menos uploads, onde só procura executáveis e arquivos disfarçados), usuários, papéis, plugins ativos e opções críticas do banco.' );
		echo '<div class="woso-grade woso-grade-3"><div class="woso-num"><span>Última conferência</span><strong>' . esc_html( self::quando( self::g( $u, 'rodada', 0 ) ) ) . '</strong></div>'
			. '<div class="woso-num"><span>Arquivos</span><strong>' . esc_html( number_format_i18n( (int) self::g( $u, 'arquivos', 0 ) ) ) . '</strong></div>'
			. '<div class="woso-num"><span>Críticos · avisos</span><strong>' . (int) self::g( $u, 'criticos', 0 ) . ' · ' . (int) self::g( $u, 'avisos', 0 ) . '</strong></div></div>';
		echo '<div class="woso-acoes">';
		self::botao( 'conferir_agora', 'arquivos', 'Conferir agora', 'button-primary' );
		echo '</div>';
		self::fim_cartao();
		self::achados( $e );

		global $wpdb;
		$wpc = ABSPATH . 'wp-config.php';
		if ( ! file_exists( $wpc ) ) {
			$wpc = dirname( ABSPATH ) . '/wp-config.php';
		}
		$perm = file_exists( $wpc ) ? substr( sprintf( '%o', fileperms( $wpc ) ), -3 ) : '';
		$itens = array(
			array( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT, 'Edição de arquivos pelo painel desligada', 'DISALLOW_FILE_EDIT no wp-config.', 'Disable PHP file editing' ),
			array( 'wp_' !== $wpdb->prefix, 'Prefixo do banco diferente do padrão', 'Prefixo atual: ' . $wpdb->prefix . '. Trocar o prefixo de um site no ar não compensa o risco.', 'DB prefix' ),
			array( ! ( defined( 'WP_DEBUG_DISPLAY' ) && WP_DEBUG_DISPLAY && defined( 'WP_DEBUG' ) && WP_DEBUG ), 'Erros do PHP não aparecem para o visitante', 'WP_DEBUG_DISPLAY desligado.', '' ),
			array( '' !== $perm && ! is_writable( $wpc ), 'wp-config.php sem escrita para o PHP', '' !== $perm ? 'Permissão ' . $perm . ( is_writable( $wpc ) ? ' (o PHP consegue escrever: corrigir no servidor)' : '' ) . '.' : 'Não encontrado.', 'File permissions' ),
			array( ! is_writable( WPMU_PLUGIN_DIR ), 'mu-plugins sem escrita para o PHP', 'Os mu-plugins (este painel incluído) são do root no servidor.', 'File permissions' ),
			array( is_ssl() || ( isset( $_SERVER['HTTP_X_FORWARDED_PROTO'] ) && 'https' === $_SERVER['HTTP_X_FORWARDED_PROTO'] ), 'Painel acessado por HTTPS', '', '' ),
		);
		self::cartao( 'Conferências do site', 'WordPress ' . get_bloginfo( 'version' ) . ' · PHP ' . PHP_VERSION . '.' );
		foreach ( $itens as $i ) {
			echo '<div class="woso-linha"><div class="woso-txt"><span class="woso-rot">' . esc_html( $i[1] ) . '</span><p>' . esc_html( $i[2] ) . '</p><div class="woso-tags">' . self::etiquetas( '', $i[3] ) . '</div></div><div class="woso-ctl">'
				. self::selo( $i[0] ? 'bom' : 'ruim', $i[0] ? 'ok' : 'atenção' ) . '</div></div>';
		}
		echo '<p class="woso-nota">Backups do banco e dos arquivos rodam no servidor (diário, com cópia fora) e não dependem do WordPress. Restaurar só no servidor.</p>';
		self::fim_cartao();
	}

	private static function secao_comentarios( $e ) {
		$cont = wp_count_comments();
		$abre = 'open' === get_option( 'default_comment_status' );
		self::cartao( 'Situação', ( $abre ? 'Comentários abertos por padrão em posts novos.' : 'Comentários fechados por padrão (Configurações › Discussão).' )
			. ' Pendentes: ' . (int) $cont->moderated . ' · spam: ' . (int) $cont->spam . ' · aprovados: ' . (int) $cont->approved . '.' );
		self::abrir( 'salvar', 'comentarios' );
		self::chave( 'o[isca_comentarios]', WOSO_Guarda::opcao( 'isca_comentarios' ), 'Isca (honeypot) nos comentários', 'Robô que preenche o campo escondido é bloqueado na hora.', 'site', 'Detect spambots posting comments' );
		self::chave( 'o[ts_comentarios]', WOSO_Guarda::opcao( 'ts_comentarios' ), 'Captcha (Turnstile) nos comentários', 'O script da Cloudflare carrega só em posts com comentário aberto, para visitantes.', 'site', 'Enable CAPTCHA on comment forms' );
		self::numero( 'o[spam_limite]', WOSO_Guarda::opcao( 'spam_limite' ), 0, 50, 'comentários', 'Bloquear IP com spam', 'IP com este número de comentários marcados como spam é bloqueado por 24 h no nginx. 0 = desligado.', 'site', 'Auto block spammer IPs' );
		self::numero( 'o[spam_lixeira_dias]', WOSO_Guarda::opcao( 'spam_lixeira_dias' ), 0, 365, 'dias', 'Apagar spam antigo', 'Spam mais velho que isso é apagado de vez, uma vez por dia. 0 = nunca.', 'site', 'Trash spam comments after' );
		self::fechar();
		self::fim_cartao();
	}

	private static function secao_ferramentas( $e ) {
		self::cartao( 'Consultar IP ou domínio', 'Dono da rede, país e contato de abuso (RDAP, o sucessor do WHOIS). A consulta sai do seu navegador direto para o rdap.org; o servidor não participa.' );
		echo '<div class="woso-form-linha"><input type="text" id="woso-rdap" size="34" placeholder="IP ou domínio" aria-label="IP ou domínio"> <button type="button" class="button" id="woso-rdap-ir">Consultar</button></div><pre class="woso-saida" id="woso-rdap-saida" hidden></pre>';
		self::fim_cartao();

		self::cartao( 'Testar uma senha', 'Roda só no seu navegador (zxcvbn, o mesmo medidor do WordPress). Nada é enviado.' );
		echo '<div class="woso-form-linha"><input type="password" id="woso-senha" size="34" autocomplete="off" aria-label="Senha para testar"> <span id="woso-senha-nota" class="woso-selo" hidden></span></div>';
		self::fim_cartao();

		self::cartao( 'Exportar e importar a configuração', 'O arquivo tem as opções do site e as regras do servidor; nenhum segredo (chaves, endereço do login, 2FA) vai junto.' );
		echo '<p><a class="button" href="' . esc_url( wp_nonce_url( admin_url( 'admin-post.php?action=woso_guarda_exportar' ), 'woso_guarda_exportar' ) ) . '">Baixar a configuração (JSON)</a></p>';
		self::abrir( 'importar', 'ferramentas' );
		echo '<p><label for="woso-json">Colar o JSON exportado</label><br><textarea id="woso-json" name="json" rows="6" class="large-text code" spellcheck="false"></textarea></p>';
		self::fechar( 'Importar', 'button-secondary', 'Importar esta configuração? O que estiver diferente muda (e afrouxar avisa os dois destinatários).' );
		self::fim_cartao();

		self::cartao( 'Restaurar os padrões', 'Volta todas as opções do site e as regras do servidor ao padrão (os valores de antes do painel). Bloqueios, liberados e o 2FA não mudam.' );
		self::botao( 'padroes', 'ferramentas', 'Restaurar os padrões', 'button-link-delete', array(), 'Restaurar todos os padrões?' );
		self::fim_cartao();
	}

	private static function secao_registros( $e ) {
		$ev = (array) self::g( $e, 'eventos', array() );
		self::cartao( 'Auditoria', 'Logins, plugins, atualizações, usuários, 2FA e mudanças no painel (cópia no servidor, fora do alcance do PHP).' );
		self::tabela_eventos( $ev, true );
		self::fim_cartao();

		self::cartao( 'Pedidos do painel ao servidor' );
		$l = array();
		foreach ( (array) self::g( $e, 'pedidos', array() ) as $x ) {
			$st  = (string) self::g( $x, 'status', '' );
			$l[] = array( esc_html( self::quando( self::g( $x, 'quando', 0 ) ) ), self::selo( 'aplicado' === $st ? 'bom' : 'ruim', $st ), esc_html( (string) self::g( $x, 'resumo', '' ) ), esc_html( (string) self::g( $x, 'quem', '' ) ) );
		}
		self::tabela( array( 'Quando', 'Situação', 'Pedido', 'Quem' ), $l, 'Nenhum pedido ainda.' );
		self::fim_cartao();

		self::cartao( 'Páginas inexistentes recentes (404 e 403)', 'Os últimos vistos pelo servidor (sem imagens, CSS e JS).', 'woso-404' );
		$l = array();
		foreach ( (array) self::g( $e, 'r404', array() ) as $x ) {
			$l[] = array( esc_html( self::quando( self::g( $x, 't', 0 ) ) ), '<code>' . esc_html( (string) self::g( $x, 'ip', '' ) ) . '</code>', esc_html( (string) self::g( $x, 'st', '' ) ), '<code>' . esc_html( (string) self::g( $x, 'uri', '' ) ) . '</code>' );
		}
		self::tabela( array( 'Quando', 'IP', 'Status', 'Endereço' ), $l, 'Nenhum ainda.', 'Filtrar por IP ou endereço' );
		self::fim_cartao();

		self::cartao( 'Política de conteúdo (CSP), modo relatório', 'O que o navegador dos visitantes avisaria se a CSP fosse aplicada (amostra de 1 em 5 páginas, últimos 7 dias). Serve para fechar a política sem quebrar o site.' );
		$l = array();
		foreach ( self::csp_resumo() as $k => $n ) {
			list( $dir, $host ) = explode( '|', $k, 2 );
			$l[] = array( esc_html( $dir ), '<code>' . esc_html( $host ) . '</code>', (int) $n );
		}
		self::tabela( array( 'Diretiva', 'Origem barrada', 'Avisos' ), $l, 'Nenhum aviso nos últimos 7 dias.' );
		self::fim_cartao();
	}

	private static function csp_resumo() {
		if ( ! is_readable( self::CSP_LOG ) ) {
			return array();
		}
		$t = @filesize( self::CSP_LOG ); // phpcs:ignore
		$f = @fopen( self::CSP_LOG, 'rb' ); // phpcs:ignore
		if ( ! $f ) {
			return array();
		}
		fseek( $f, max( 0, (int) $t - 512 * 1024 ) );
		$dados = (string) fread( $f, 512 * 1024 );
		fclose( $f );
		$r = array();
		foreach ( explode( "\n", $dados ) as $l ) {
			$j = json_decode( $l, true );
			if ( is_array( $j ) && (int) self::g( $j, 't', 0 ) > time() - 7 * DAY_IN_SECONDS ) {
				$k       = (string) self::g( $j, 'dir', '?' ) . '|' . (string) self::g( $j, 'host', '?' );
				$r[ $k ] = ( isset( $r[ $k ] ) ? $r[ $k ] : 0 ) + 1;
			}
		}
		arsort( $r );
		return array_slice( $r, 0, 30, true );
	}

	private static function tabela_eventos( $ev, $filtro ) {
		$nomes = array(
			'login_ok' => 'login', 'login_falha' => 'login recusado', 'logout' => 'saída', 'plugin_ativado' => 'plugin ativado',
			'plugin_desativado' => 'plugin desativado', 'atualizacao' => 'atualização', 'tema_trocado' => 'tema trocado', 'usuario_criado' => 'usuário criado',
			'papel_trocado' => 'papel trocado', 'usuario_apagado' => 'usuário apagado', 'perfil' => 'perfil alterado', 'senha_redefinida' => 'senha redefinida',
			'2fa_ativado' => '2FA ativado', '2fa_desligado' => '2FA desligado', 'admin_sem_2fa' => 'admin sem 2FA', 'painel_pedido' => 'pedido no painel',
			'painel_codigo_errado' => 'código errado no painel', 'config_alterada' => 'configuração alterada', 'painel_liberado' => 'edição liberada',
			'painel_travado' => 'edição travada', 'sessoes_encerradas' => 'sessões encerradas', 'saida_fora_da_lista' => 'saída fora da lista',
			'spam_limite' => 'IP com spam', 'cadastro_pendente' => 'cadastro pendente', 'config_importada' => 'configuração importada',
		);
		$l     = array();
		foreach ( $ev as $x ) {
			if ( ! is_array( $x ) ) {
				continue;
			}
			$t   = (string) self::g( $x, 'ev', '' );
			$det = $x;
			unset( $det['t'], $det['ev'], $det['ip'], $det['u'] );
			$ruim = in_array( $t, array( 'login_falha', 'painel_codigo_errado', 'admin_sem_2fa', 'saida_fora_da_lista', 'usuario_criado', 'papel_trocado', '2fa_desligado' ), true )
				|| ( 'config_alterada' === $t && ! empty( $x['afrouxa'] ) );
			$l[]  = array( esc_html( self::quando( self::g( $x, 't', 0 ) ) ), self::selo( $ruim ? 'aviso' : 'neutro', isset( $nomes[ $t ] ) ? $nomes[ $t ] : $t ), '<code>' . esc_html( (string) self::g( $x, 'ip', '' ) ) . '</code>',
				'<small>' . esc_html( self::detalhe( $t, $det ) ) . '</small>' );
		}
		self::tabela( array( 'Quando', 'Evento', 'IP', 'Detalhe' ), $l, 'Sem eventos ainda.', $filtro ? 'Filtrar eventos (ex.: login, plugin, 2FA, um IP)' : '' );
	}

	/** Detalhe de um evento em texto: "campo: de -> para" nas configurações; "chave valor" no resto. */
	private static function detalhe( $tipo, $det ) {
		if ( 'config_alterada' === $tipo ) {
			$t = (string) self::g( $det, 'campo', '' ) . ': ' . self::valor( self::g( $det, 'de', '' ) ) . ' → ' . self::valor( self::g( $det, 'para', '' ) );
			return $t . ( ! empty( $det['afrouxa'] ) ? ' (afrouxou)' : '' ) . ' · usuário ' . (int) self::g( $det, 'uid', 0 );
		}
		$nomes = array( 'uid' => 'usuário', 'por' => 'por', 'alvo' => 'alvo', 'tipo' => 'tipo', 'motivo' => 'motivo', 'tela' => 'tela', 'plugin' => 'plugin',
			'papel' => 'papel', 'de' => 'de', 'para' => 'para', 'n' => 'quantos', 'host' => 'destino', 'origem' => 'origem', 'mudou' => 'mudou' );
		$p     = array();
		foreach ( $det as $k => $v ) {
			$p[] = ( isset( $nomes[ $k ] ) ? $nomes[ $k ] : $k ) . ' ' . self::valor( $v );
		}
		return substr( implode( ' · ', $p ), 0, 240 );
	}

	private static function valor( $v ) {
		if ( is_bool( $v ) ) {
			return $v ? 'sim' : 'não';
		}
		if ( is_array( $v ) ) {
			return substr( (string) wp_json_encode( $v, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES ), 0, 120 );
		}
		$v = (string) $v;
		return '' === $v ? '(vazio)' : $v;
	}

	private static function secao_config( $e ) {
		$cfg   = self::cfg();
		$login = (array) self::g( $e, 'login', array() );
		self::cartao( 'Alertas por e-mail', 'Alertas críticos (arquivo alterado, admin novo, vigia parado, proteção afrouxada) sempre vão e não se desligam daqui.' );
		self::abrir( 'salvar', 'config' );
		self::chave( 's[alerta_cada_bloqueio]', ! empty( $cfg['alerta_cada_bloqueio'] ), 'E-mail a cada bloqueio', 'Agrupado: no máximo 1 a cada 10 min. Pico de bloqueios avisa sempre.', 'servidor', 'Enable IP lockout email notification' );
		self::fechar();
		self::fim_cartao();

		self::cartao( 'Sal das sessões', 'Um sufixo nos salts do WordPress: trocar derruba todas as sessões (inclusive a sua). Última troca: ' . self::quando( self::g( $e, 'sal_girado', 0 ) ) . '.' );
		self::abrir( 'salvar', 'config' );
		self::chave( 's[sal_semanal]', ! empty( $cfg['sal_semanal'] ), 'Trocar toda semana, de madrugada', 'Entre 03:00 e 05:00, para não derrubar ninguém no meio do trabalho.', 'servidor', 'Salt postfix' );
		self::fechar();
		self::botao( 'girar_sal', 'config', 'Trocar o sal agora', '', array(), 'Trocar o sal agora derruba todas as sessões, inclusive a sua. Continuar?' );
		self::fim_cartao();

		self::cartao( 'Definido só no servidor', 'Mudam só com comando no servidor: um invasor com sessão de admin não consegue mexer.' );
		$itens = array(
			array( 'Quem atende o login', 'guarda' === self::g( $login, 'modo' ) ? 'nginx (WP OpenSentinel)' : 'AIOS (convivência até a fase 5)', 'woso-guarda-segredos --modo' ),
			array( 'Lista de saída por plugin', 'bloquear' === self::g( $login, 'saida' ) ? 'bloqueando' : 'relatório (só avisa)', 'woso-guarda-segredos --saida' ),
			array( 'IP do visitante', 'real_ip do nginx com as faixas da Cloudflare (o cabeçalho forjado é ignorado)', 'nginx' ),
			array( 'Destinatários dos alertas', 'responsável técnico e dono (arquivo do servidor)', 'woso-enviar-alerta' ),
			array( 'Aceitar mudança de arquivo', 'só no servidor', 'woso-sentinela --aceitar' ),
		);
		foreach ( $itens as $i ) {
			echo '<div class="woso-linha"><div class="woso-txt"><span class="woso-rot">' . esc_html( $i[0] ) . '</span><p>' . esc_html( $i[1] ) . '</p></div><div class="woso-ctl"><code>' . esc_html( $i[2] ) . '</code></div></div>';
		}
		self::fim_cartao();
	}

	private static function secao_aios( $e ) {
		$st = array(
			'r' => array( 'bom', 'recriado' ),
			's' => array( 'bom', 'no servidor' ),
			'm' => array( 'bom', 'de outro jeito, melhor' ),
			'n' => array( 'neutro', 'não se aplica' ),
			'b' => array( 'aviso', 'backlog' ),
		);
		$itens = array(
			'Painel' => array(
				array( 'Dashboard e nota de segurança', 'r', 'Visão geral (nota de proteção com recomendações)' ),
				array( 'Locked IP addresses', 'r', 'Bloqueios de IP' ),
				array( 'Permanent block list', 'r', 'Bloqueios de IP (escalonado até 30 dias; lista do AIOS importada)' ),
				array( 'Audit logs', 'r', 'Registros › Auditoria (e vigia do banco no servidor)' ),
				array( 'Debug logs', 's', 'journal do servidor (journalctl -t woso-banidor)' ),
			),
			'Segurança de usuários' => array(
				array( 'Admin username / display name', 'r', 'Usuários › Contas que merecem atenção' ),
				array( 'Login lockout (tentativas, tempo, máximo)', 'r', 'Login › Tentativas e bloqueio' ),
				array( 'Instantly lockout invalid usernames', 'r', 'Login › Tentativas e bloqueio' ),
				array( 'Instantly lockout specific usernames', 'r', 'Login › Nomes proibidos' ),
				array( 'Generic login error message', 'r', 'Login › Mensagem de erro' ),
				array( 'Lockout email notification', 'r', 'Configurações › Alertas' ),
				array( 'Allow unlock requests (por e-mail)', 'b', 'hoje: desbloquear e liberar pelo painel' ),
				array( 'Login whitelist', 'r', 'Bloqueios de IP › Liberados' ),
				array( 'Force logout', 'r', 'Login › Sessão' ),
				array( 'Logged in users', 'r', 'Usuários › Sessões ativas (com encerrar)' ),
				array( 'Manual registration approval', 'r', 'Usuários › Senhas e cadastro' ),
				array( 'Salt postfix', 'r', 'Configurações › Sal das sessões' ),
				array( 'HTTP authentication', 'b', 'melhor com Cloudflare Access na frente do /wp-admin' ),
				array( 'Disable application password', 'r', 'Usuários › Senhas e cadastro' ),
				array( 'Disable users enumeration', 's', 'Firewall › Sempre ligado' ),
				array( 'Enforce strong passwords', 'r', 'Usuários › Senha mínima (checagem no HIBP: backlog)' ),
				array( 'Two-factor authentication (TFA)', 'r', '2FA próprio com QR code e códigos de emergência' ),
			),
			'Banco de dados' => array(
				array( 'DB prefix', 'r', 'Arquivos e banco › Conferências (já não é o padrão)' ),
				array( 'Database backup', 's', 'backups diários do servidor, com cópia fora' ),
			),
			'Arquivos' => array(
				array( 'File change detection', 's', 'vigia a cada 5 min (Arquivos e banco)' ),
				array( 'Malware scan (premium)', 'm', 'vigia procura executáveis e arquivos disfarçados em uploads' ),
				array( 'File permissions', 'r', 'Arquivos e banco › Conferências' ),
				array( 'Disable PHP file editing', 's', 'DISALLOW_FILE_EDIT no wp-config' ),
				array( 'Prevent access to default WP files / delete them', 's', 'nginx nega; o vigia avisa se voltarem' ),
				array( 'Host system logs', 'n', 'logs no servidor (journal e container)' ),
				array( 'Copy protection', 'r', 'Firewall › Conteúdo' ),
				array( 'Prevent display inside a frame', 's', 'X-Frame-Options sempre' ),
				array( 'Prevent hotlinking', 'b', 'risco para o Google Imagens; avaliar' ),
			),
			'Firewall' => array(
				array( 'PHP rules / .htaccess rules / 5G legacy', 'n', 'o nginx não lê .htaccess; as regras equivalentes estão no nginx' ),
				array( 'Basic firewall', 's', 'Firewall › Sempre ligado' ),
				array( 'Block debug log / listing directory / trace and track', 's', 'Firewall › Sempre ligado' ),
				array( 'XML-RPC pingback', 's', 'xmlrpc.php fechado' ),
				array( '6G / bad query strings / advanced character filter', 'r', 'Firewall › Regras do nginx' ),
				array( 'Ban POST with blank headers', 'r', 'Firewall › POST sem User-Agent' ),
				array( 'Block user-agents / IP blacklist', 'r', 'Firewall › User-Agents; Bloqueios de IP' ),
				array( 'Block fake Googlebots', 's', 'DNS e faixas oficiais; robôs reais nunca bloqueados' ),
				array( 'Forbid proxy comment posting', 'n', 'atrás da Cloudflare todo visitante chega por proxy' ),
				array( 'Disable RSS and ATOM', 'r', 'Firewall › Conteúdo' ),
				array( 'Disallow unauthorized REST requests', 'r', 'Firewall › API REST' ),
				array( 'Upgrade unsafe HTTP calls', 'm', 'lista de saída por plugin (cada plugin só fala com os destinos dele)' ),
				array( 'Country blocking (premium)', 'b', 'melhor numa regra da Cloudflare' ),
			),
			'Força bruta' => array(
				array( 'Rename login page', 's', 'portão no nginx (Login › Endereço secreto)' ),
				array( 'Cookie based brute force prevention', 's', 'o cookie do portão é exatamente isso' ),
				array( 'CAPTCHA (login, cadastro, senha, comentários)', 'r', 'Turnstile em Login e Comentários' ),
				array( 'CAPTCHA WooCommerce', 'n', 'sem WooCommerce' ),
				array( 'CAPTCHA em página protegida por senha', 'b', '' ),
				array( '404 detection / Smart 404', 'r', 'Bloqueios › Páginas inexistentes' ),
				array( 'Honeypot', 'r', 'Login › Isca' ),
			),
			'Spam' => array(
				array( 'Comment spam (spambots)', 'r', 'Comentários › Isca e Turnstile' ),
				array( 'Trash spam comments after N days', 'r', 'Comentários' ),
				array( 'Auto block spammer IPs', 'r', 'Comentários' ),
				array( 'Spammer IP list (relatório)', 'b', '' ),
			),
			'Ferramentas e configurações' => array(
				array( 'Password tool', 'r', 'Ferramentas › Testar senha' ),
				array( 'WHOIS lookup', 'r', 'Ferramentas › Consultar IP (RDAP)' ),
				array( 'Custom .htaccess rules', 'n', 'editar o servidor pelo painel abriria porta para invasor' ),
				array( 'Visitor lockout (manutenção)', 'r', 'Firewall › Modo manutenção' ),
				array( 'Import / export / reset', 'r', 'Ferramentas' ),
				array( 'Remove WP generator meta', 'r', 'Firewall › Conteúdo' ),
				array( 'IP retrieval method', 's', 'nginx real_ip com faixas da Cloudflare' ),
				array( 'Backup .htaccess / wp-config', 's', 'backups do servidor' ),
				array( 'Debug mode / delete settings on uninstall', 'n', 'mu-plugin e journal do servidor' ),
			),
		);
		$conta = array();
		foreach ( $itens as $grupo ) {
			foreach ( $grupo as $i ) {
				$conta[ $i[1] ] = ( isset( $conta[ $i[1] ] ) ? $conta[ $i[1] ] : 0 ) + 1;
			}
		}
		$sub = array();
		foreach ( $st as $k => $s ) {
			if ( isset( $conta[ $k ] ) ) {
				$sub[] = $conta[ $k ] . ' ' . $s[1];
			}
		}
		echo '<p class="woso-nota">Cada recurso do AIOS (5.5 e premium) e onde ele ficou aqui: ' . esc_html( implode( ' · ', $sub ) ) . '.</p>';
		foreach ( $itens as $grupo => $lista ) {
			self::cartao( $grupo );
			$l = array();
			foreach ( $lista as $i ) {
				$l[] = array( esc_html( $i[0] ), self::selo( $st[ $i[1] ][0], $st[ $i[1] ][1] ), esc_html( $i[2] ) );
			}
			self::tabela( array( 'No AIOS', 'Situação', 'Aqui' ), $l );
			self::fim_cartao();
		}
	}

	// ------------------------------------------------------------------ aparência

	public static function estilos() {
		?>
<style>
.woso{--c-fundo:#f6f7f9;--c-borda:#e3e6ea;--c-texto:#1d2327;--c-fraco:#646970;--c-bom:#0a7d4f;--c-bom-f:#e6f4ee;--c-ruim:#b32d2e;--c-ruim-f:#fcf0f1;--c-aviso:#8a5a00;--c-aviso-f:#fcf3e0;--c-acento:#1f5fbf;max-width:1280px}
.woso .woso-topo{display:flex;align-items:center;justify-content:space-between;gap:16px;margin:12px 0 8px;flex-wrap:wrap}
.woso .woso-marca{display:flex;align-items:center;gap:12px}.woso .woso-marca .dashicons{font-size:36px;width:36px;height:36px;color:var(--c-acento)}
.woso .woso-marca h1{margin:0;padding:0;font-size:23px;line-height:1.2}.woso .woso-marca p{margin:0;color:var(--c-fraco)}
.woso-selo{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12px;font-weight:600;line-height:18px;white-space:nowrap}
.woso-bom{background:var(--c-bom-f);color:var(--c-bom)}.woso-ruim{background:var(--c-ruim-f);color:var(--c-ruim)}.woso-aviso{background:var(--c-aviso-f);color:var(--c-aviso)}.woso-neutro{background:#f0f0f1;color:#3c434a}
.woso .woso-barra{display:flex;align-items:center;gap:12px;flex-wrap:wrap;background:#fff;border:1px solid var(--c-borda);border-left:4px solid #8c8f94;border-radius:8px;padding:10px 14px;margin:10px 0 16px}
.woso .woso-barra>div{flex:1 1 320px}.woso .woso-barra-bom{border-left-color:var(--c-bom)}.woso .woso-barra-ruim{border-left-color:var(--c-ruim)}.woso .woso-barra-aviso{border-left-color:#dba617}
.woso .woso-corpo{display:grid;grid-template-columns:220px minmax(0,1fr);gap:20px;align-items:start}
.woso .woso-nav{position:sticky;top:44px;background:#fff;border:1px solid var(--c-borda);border-radius:10px;padding:6px}
.woso .woso-nav a{display:flex;align-items:center;gap:8px;padding:8px 10px;border-radius:6px;text-decoration:none;color:var(--c-texto)}
.woso .woso-nav a:hover{background:var(--c-fundo)}.woso .woso-nav a.ativo{background:#eaf1fb;color:var(--c-acento);font-weight:600}
.woso .woso-nav .dashicons{font-size:18px;width:18px;height:18px;color:var(--c-fraco)}.woso .woso-nav a.ativo .dashicons{color:var(--c-acento)}
.woso .woso-titulo-secao{font-size:20px;margin:4px 0 14px}
.woso .woso-cartao{background:#fff;border:1px solid var(--c-borda);border-radius:10px;margin:0 0 16px;overflow:hidden}
.woso .woso-cartao>header{padding:14px 18px 10px;border-bottom:1px solid var(--c-borda)}.woso .woso-cartao>header h2{margin:0;font-size:15px}
.woso .woso-cartao>header p{margin:4px 0 0;color:var(--c-fraco)}.woso .woso-cartao-corpo{padding:6px 18px 14px}
.woso fieldset{border:0;margin:0;padding:0;min-width:0}.woso fieldset[disabled]{opacity:.75}
.woso .woso-linha{display:flex;justify-content:space-between;align-items:center;gap:18px;padding:12px 0;border-bottom:1px solid #f0f0f1}
.woso .woso-linha:last-child{border-bottom:0}.woso .woso-linha-larga{flex-wrap:wrap}.woso .woso-linha-larga .woso-ctl{flex:1 1 100%}
.woso .woso-linha-larga textarea{width:100%;font-family:Consolas,Monaco,monospace;font-size:13px}
.woso .woso-txt{flex:1 1 auto;min-width:0}.woso .woso-txt label,.woso .woso-rot{font-weight:600;display:block}
.woso .woso-txt p{margin:3px 0 0;color:var(--c-fraco)}.woso .woso-ctl{flex:0 0 auto;text-align:right}.woso .woso-un{color:var(--c-fraco)}
.woso .woso-tags{margin-top:5px;display:flex;gap:6px;flex-wrap:wrap}.woso .woso-tag{font-size:11px;padding:0 7px;border-radius:4px;line-height:18px;border:1px solid var(--c-borda);color:var(--c-fraco)}
.woso .woso-tag-site{border-color:#b8d4f5;color:#1f5fbf;background:#f2f7fd}.woso .woso-tag-serv{border-color:#cbb7e8;color:#5b3a99;background:#f7f3fd}
.woso .woso-sw{position:relative;display:inline-block;width:44px;height:24px;cursor:pointer}.woso .woso-sw input{position:absolute;opacity:0;width:44px;height:24px;margin:0;cursor:pointer}
.woso .woso-sw span{position:absolute;inset:0;background:#c3c4c7;border-radius:999px;transition:background .15s}
.woso .woso-sw span:before{content:"";position:absolute;width:18px;height:18px;left:3px;top:3px;background:#fff;border-radius:50%;transition:transform .15s;box-shadow:0 1px 2px rgba(0,0,0,.25)}
.woso .woso-sw input:checked+span{background:var(--c-bom)}.woso .woso-sw input:checked+span:before{transform:translateX(20px)}
.woso .woso-sw input:focus-visible+span{outline:2px solid var(--c-acento);outline-offset:2px}.woso fieldset[disabled] .woso-sw{cursor:not-allowed}
.woso .woso-acoes{display:flex;justify-content:flex-end;gap:8px;padding-top:10px}.woso form.alterado .woso-acoes .button-primary{box-shadow:0 0 0 3px rgba(31,95,191,.25)}
.woso .woso-inline{display:inline-block;margin:0 4px 0 0}.woso .woso-form-linha{display:flex;gap:10px;align-items:center;flex-wrap:wrap;padding:8px 0}
.woso .woso-form-linha fieldset{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.woso .woso-form-linha .woso-acoes{padding:0}
.woso .woso-fixa .woso-trava{color:var(--c-bom);font-weight:600;white-space:nowrap}.woso .woso-fixa .dashicons{font-size:16px;width:16px;height:16px;vertical-align:-3px}
.woso .woso-tabela-rolagem{overflow-x:auto}.woso .woso-tabela{width:100%;border-collapse:collapse;font-size:13px}
.woso .woso-tabela th{text-align:left;font-weight:600;color:var(--c-fraco);border-bottom:1px solid var(--c-borda);padding:8px 10px;white-space:nowrap}
.woso .woso-tabela td{padding:8px 10px;border-bottom:1px solid #f0f0f1;vertical-align:top;overflow-wrap:anywhere}.woso .woso-tabela tr:hover td{background:#fafbfc}
.woso .woso-tabela hr{border:0;border-top:1px dashed var(--c-borda);margin:6px 0}.woso .woso-filtro input{width:100%;max-width:360px}
.woso .woso-vazio,.woso .woso-nota{color:var(--c-fraco)}.woso .woso-nota{margin:10px 0 0}
.woso .woso-heroi{display:flex;align-items:center;gap:24px;background:#fff;border:1px solid var(--c-borda);border-radius:10px;padding:18px 22px;margin-bottom:16px}
.woso .woso-anel{position:relative;width:120px;height:120px;flex:0 0 120px}.woso .woso-anel svg{width:120px;height:120px;transform:rotate(-90deg)}
.woso .woso-anel circle{fill:none;stroke-width:12}.woso .woso-anel .fundo{stroke:#eef0f2}.woso .woso-anel .valor{stroke-linecap:round}
.woso .woso-anel.woso-bom .valor{stroke:var(--c-bom)}.woso .woso-anel.woso-aviso .valor{stroke:#dba617}.woso .woso-anel.woso-ruim .valor{stroke:var(--c-ruim)}
.woso .woso-anel{background:none}.woso .woso-anel>div{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}
.woso .woso-anel strong{font-size:32px;line-height:1;color:var(--c-texto)}.woso .woso-anel span{color:var(--c-fraco);font-size:12px}
.woso .woso-heroi h3{margin:0 0 4px;font-size:17px}.woso .woso-heroi p{margin:0;color:var(--c-fraco);max-width:640px}
.woso .woso-grade{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:12px;margin:0 0 16px}.woso .woso-grade-3{grid-template-columns:repeat(3,minmax(0,1fr));margin:10px 0}
.woso .woso-num{display:flex;flex-direction:column;gap:2px;background:#fff;border:1px solid var(--c-borda);border-radius:10px;padding:12px 14px;text-decoration:none;color:var(--c-texto)}
.woso a.woso-num:hover{border-color:#b8d4f5}.woso .woso-num span{color:var(--c-fraco);font-size:12px}.woso .woso-num strong{font-size:20px}.woso .woso-num small{color:var(--c-fraco)}
.woso .woso-lista-ok{margin:6px 0 0;padding:0;list-style:none}.woso .woso-lista-ok li{display:flex;gap:10px;align-items:flex-start;padding:9px 0;border-bottom:1px solid #f0f0f1}
.woso .woso-lista-ok li>div{flex:1}.woso .woso-lista-ok p{margin:2px 0 0;color:var(--c-fraco)}.woso .woso-lista-ok .falta .dashicons{color:#dba617}.woso .woso-lista-ok .ok .dashicons{color:var(--c-bom)}
.woso .woso-lista-ok .ok{padding:5px 0}.woso .woso-saida{background:#1d2327;color:#e2e4e7;padding:12px;border-radius:8px;max-height:320px;overflow:auto;white-space:pre-wrap}
.woso code.woso-segredo{user-select:all}
@media (max-width:960px){.woso .woso-corpo{grid-template-columns:minmax(0,1fr)}.woso .woso-nav{position:static;display:flex;flex-wrap:wrap}.woso .woso-grade-3{grid-template-columns:1fr}.woso .woso-linha{flex-wrap:wrap}.woso .woso-ctl{text-align:left}}
</style>
		<?php
	}

	public static function scripts() {
		?>
<script>
(function () {
	var raiz = document.querySelector('.woso');
	if (!raiz) { return; }
	raiz.addEventListener('change', function (e) {
		var f = e.target.closest('form.woso-form');
		if (f) { f.classList.add('alterado'); }
		if (e.target.matches('[data-marca]')) {
			var t = e.target.closest('table');
			t.querySelectorAll('tbody input[type=checkbox]').forEach(function (c) { if (c.closest('tr').style.display !== 'none') { c.checked = e.target.checked; } });
		}
	});
	raiz.addEventListener('click', function (e) {
		var b = e.target.closest('[data-confirmar]');
		if (b && !window.confirm(b.getAttribute('data-confirmar'))) { e.preventDefault(); return; }
		var m = e.target.closest('[data-mostra]');
		if (m) { var s = m.parentNode.querySelector('[data-segredo]'); var v = s.getAttribute('data-segredo'); if (s.textContent === v) { s.textContent = v.replace(/\/[^/]+$/, '/') + '••••••••'; m.textContent = 'Mostrar'; } else { s.textContent = v; m.textContent = 'Esconder'; } }
		var c = e.target.closest('[data-copia]');
		if (c && navigator.clipboard) { navigator.clipboard.writeText(c.parentNode.querySelector('[data-segredo]').getAttribute('data-segredo')); c.textContent = 'Copiado'; setTimeout(function () { c.textContent = 'Copiar'; }, 1500); }
	});
	raiz.querySelectorAll('[data-filtra]').forEach(function (i) {
		i.addEventListener('input', function () {
			var q = i.value.toLowerCase(); var t = document.getElementById(i.getAttribute('data-filtra'));
			t.querySelectorAll('tbody tr').forEach(function (r) { r.style.display = r.textContent.toLowerCase().indexOf(q) === -1 ? 'none' : ''; });
		});
	});
	var barra = raiz.querySelector('[data-ate]');
	if (barra) {
		var ate = parseInt(barra.getAttribute('data-ate'), 10) * 1000, alvo = barra.querySelector('.woso-resta');
		var passo = function () { var r = Math.max(0, Math.round((ate - Date.now()) / 1000)); alvo.textContent = Math.floor(r / 60) + ' min ' + ('0' + r % 60).slice(-2) + ' s'; if (r === 0) { location.reload(); } };
		passo(); setInterval(passo, 1000);
	}
	var ir = document.getElementById('woso-rdap-ir');
	if (ir) {
		ir.addEventListener('click', function () {
			var q = document.getElementById('woso-rdap').value.trim(), out = document.getElementById('woso-rdap-saida');
			if (!q) { return; }
			var tipo = /^[0-9a-f:.]+$/i.test(q) && (q.indexOf(':') !== -1 || /^\d+\.\d+\.\d+\.\d+$/.test(q)) ? 'ip' : 'domain';
			out.hidden = false; out.textContent = 'Consultando...';
			fetch('https://rdap.org/' + tipo + '/' + encodeURIComponent(q), { credentials: 'omit', referrerPolicy: 'no-referrer' }).then(function (r) { return r.json(); }).then(function (j) {
				var linhas = [], ent = function (lista, nivel) { (lista || []).forEach(function (en) { var v = en.vcardArray && en.vcardArray[1] || []; var nome = '', mail = ''; v.forEach(function (x) { if (x[0] === 'fn') { nome = x[3]; } if (x[0] === 'email') { mail = x[3]; } }); linhas.push(new Array(nivel + 1).join('  ') + (en.roles || []).join(', ') + ': ' + nome + (mail ? ' <' + mail + '>' : '')); ent(en.entities, nivel + 1); }); };
				linhas.push('Nome: ' + (j.name || j.ldhName || '-'));
				if (j.startAddress) { linhas.push('Faixa: ' + j.startAddress + ' - ' + j.endAddress); }
				if (j.country) { linhas.push('País: ' + j.country); }
				(j.events || []).forEach(function (ev) { linhas.push(ev.eventAction + ': ' + ev.eventDate); });
				ent(j.entities, 0);
				out.textContent = linhas.join('\n');
			}).catch(function () { out.textContent = 'Não foi possível consultar (rede ou endereço inválido).'; });
		});
	}
	var senha = document.getElementById('woso-senha');
	if (senha) {
		senha.addEventListener('input', function () {
			var n = document.getElementById('woso-senha-nota');
			if (!senha.value || !window.wp || !wp.passwordStrength) { n.hidden = true; return; }
			var s = wp.passwordStrength.meter(senha.value, wp.passwordStrength.userInputDisallowedList ? wp.passwordStrength.userInputDisallowedList() : [], senha.value);
			var r = [['ruim', 'muito fraca'], ['ruim', 'muito fraca'], ['aviso', 'fraca'], ['aviso', 'média'], ['bom', 'forte']][Math.max(0, s)] || ['neutro', 'digite mais'];
			n.hidden = false; n.className = 'woso-selo woso-' + r[0]; n.textContent = r[1] + ' (' + senha.value.length + ' caracteres)';
		});
	}
})();
</script>
		<?php
	}
}

WOSO_Guarda_Painel::iniciar();
