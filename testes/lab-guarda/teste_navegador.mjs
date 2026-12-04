// Teste em NAVEGADOR REAL (Chrome sem janela) dos painéis e do carregador de scripts, no laboratório (subir.sh antes).
// Confere: (1) em toda tela nossa do admin, nenhum <form> some no DOM (formulário aninhado) e não há erro de JS;
// (2) Desempenho: salvar configurações; (3) Segurança: bloquear e liberar IP com código 2FA; (4) 2FA: trocar a chave
// e confirmar; (5) visitante: script nomodule não trava os scripts adiados, fundos múltiplos ficam intactos.
// Uso: precisa de puppeteer-core e chrome-launcher (npm i puppeteer-core chrome-launcher numa pasta qualquer):
//      node teste_navegador.mjs <pasta testes/lab-guarda>
import * as chromeLauncher from 'chrome-launcher';
import puppeteer from 'puppeteer-core';
import jsQR from 'jsqr';
import { execSync } from 'node:child_process';
import { readFileSync, writeFileSync, unlinkSync } from 'node:fs';
import { createHmac } from 'node:crypto';

const LAB = process.argv[2];
const ENV = Object.fromEntries(readFileSync(`${LAB}/.env`, 'utf8').split('\n').filter(l => l.includes('=')).map(l => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1).trim()]));
const U = 'http://localhost:8088';
let falhas = 0;
let modoGuarda = false;
const caso = (nome, ok, det = '') => { console.log((ok ? 'OK      ' : 'FALHOU  ') + nome + (ok ? '' : `  (${String(det).slice(0, 300)})`)); if (!ok) falhas++; };
const dc = (cmd, usuario = 'www-data') => execSync(`docker compose exec -T -u ${usuario} wordpress ${cmd}`, { cwd: LAB, env: { ...process.env, MSYS_NO_PATHCONV: '1' }, shell: 'bash', stdio: ['ignore', 'pipe', 'ignore'] }).toString();
const wp = a => dc(`php -d disable_functions= /usr/local/bin/wp ${a}`);
const b32 = s => { const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'; let bits = ''; for (const c of s.replace(/\s/g, '')) bits += A.indexOf(c).toString(2).padStart(5, '0'); const o = []; for (let i = 0; i + 8 <= bits.length; i += 8) o.push(parseInt(bits.slice(i, i + 8), 2)); return Buffer.from(o); };
const totp = (chave, d = 0) => { const c = Buffer.alloc(8); c.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000) + d)); const h = createHmac('sha1', chave).update(c).digest(); const o = h[19] & 15; return String((h.readUInt32BE(o) & 0x7fffffff) % 1000000).padStart(6, '0'); };
const espera = ms => new Promise(r => setTimeout(r, ms));

// preparação: 2FA do admin com segredo conhecido, sem travas, e um plugin de teste só do laboratório
const SEGREDO = Buffer.from('12345678901234567890');
wp(`eval 'WOSO_Guarda::gravar_segredo(1, "12345678901234567890"); foreach (array("woso_guarda_2fa_freio_1","woso_guarda_painel_freio_1") as $t) delete_transient($t);'`);
writeFileSync(`${LAB}/.t-nav.php`, `<?php
// Só no laboratório: scripts e fundos de teste no rodapé, com ?teste-nav=1.
add_action( 'wp_footer', function () {
	if ( ! isset( $_GET['teste-nav'] ) ) { return; }
	$u = includes_url( 'js/wp-embed.min.js' );
	echo '<script nomodule src="' . $u . '?nomodule=1"></script><script src="' . $u . '?depois=1"></script><script>window.__depoisNomodule = Date.now();</script>';
	for ( $i = 1; $i <= 4; $i++ ) { echo '<div class="t-bg" style="height:40px;background-image:url(/wp-includes/images/w-logo-blue.png?' . $i . ')"></div>'; }
	echo '<div id="t-multi" style="height:40px;background-image:url(/wp-includes/images/w-logo-blue.png?m1), url(/wp-includes/images/spinner.gif)"></div>';
	echo '<div id="t-imp" style="height:40px;background-image:url(/wp-includes/images/w-logo-blue.png?imp) !important;color:red"></div>';
}, 99 );
`);
execSync('docker compose cp .t-nav.php wordpress:/var/www/html/wp-content/mu-plugins/zz-teste-navegador.php', { cwd: LAB, env: { ...process.env, MSYS_NO_PATHCONV: '1' }, shell: 'bash', stdio: 'ignore' });
unlinkSync(`${LAB}/.t-nav.php`);
dc('sh -c "install -m 640 -o 33 -g 33 /dev/null /var/log/woso/guarda-pedidos.log; chown 0:0 /var/www/html/wp-content/mu-plugins/zz-teste-navegador.php"', 'root');

const chrome = await chromeLauncher.launch({ chromeFlags: ['--headless=new', '--no-sandbox'] });
const info = await fetch(`http://127.0.0.1:${chrome.port}/json/version`).then(r => r.json());
const browser = await puppeteer.connect({ browserWSEndpoint: info.webSocketDebuggerUrl });
try {
  // ---------------------------------------------------------------- visitante: carregador e fundos
  const v = await browser.newPage();
  const errosV = []; v.on('pageerror', e => errosV.push(String(e.message).slice(0, 120)));
  await v.setExtraHTTPHeaders({ 'X-Forwarded-Proto': 'https' });
  await v.goto(`${U}/?teste-nav=1`, { waitUntil: 'load' });
  const antes = await v.evaluate(() => ({ adiados: document.querySelectorAll('script[type="text/woso-atrasado"]').length, rodou: typeof window.__depoisNomodule }));
  caso('visitante: scripts adiados antes da interação', antes.adiados >= 3 && antes.rodou === 'undefined', JSON.stringify(antes));
  const t0 = Date.now(); await v.mouse.move(100, 100); await v.mouse.move(120, 140);
  await v.waitForFunction(() => window.__depoisNomodule > 0, { timeout: 15000 }).catch(() => {});
  const dt = Date.now() - t0;
  caso(`visitante: script nomodule não trava os seguintes (${dt} ms; antes esperaria 8 s)`, dt < 4000 && await v.evaluate(() => window.__depoisNomodule > 0), dt);
  await v.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight)); await espera(800);
  const bg = await v.evaluate(() => ({
    pend: document.querySelectorAll('.t-bg[data-woso-bg]').length,
    aplic: [...document.querySelectorAll('.t-bg')].filter(e => /w-logo-blue/.test(e.style.backgroundImage)).length,
    multi: document.getElementById('t-multi').getAttribute('style'), imp: document.getElementById('t-imp').getAttribute('style') }));
  caso('visitante: fundos simples carregam ao rolar', bg.pend === 0 && bg.aplic === 4, JSON.stringify(bg));
  caso('visitante: fundo múltiplo e !important ficam como estavam', /spinner\.gif/.test(bg.multi) && /m1\)/.test(bg.multi) && /!important/.test(bg.imp), JSON.stringify(bg));
  caso('visitante: sem erro de JavaScript', errosV.length === 0, errosV.join(' | '));
  await v.close();

  // ---------------------------------------------------------------- admin
  const p = await browser.newPage();
  await p.setViewport({ width: 1300, height: 900 });   // sem X-Forwarded-Proto: o lab não tem TLS e o admin redirecionaria para https
  const erros = []; p.on('pageerror', e => erros.push(String(e.message).slice(0, 120)));
  await p.goto(`${U}/${ENV.LAB_SLUG}/`, { waitUntil: 'load' });
  await p.type('#user_login', 'adminlab'); await p.type('#user_pass', ENV.LAB_ADMIN_SENHA);
  await Promise.all([p.waitForNavigation({ waitUntil: 'load' }), p.click('#wp-submit')]);
  caso('admin: login pelo endereço secreto', /wp-admin/.test(p.url()), p.url());

  // formulários: os que estão no HTML têm de estar no DOM (um <form> dentro de outro some)
  const SECOES = ['geral', 'login', 'usuarios', 'bloqueios', 'firewall', 'arquivos', 'comentarios', 'ferramentas', 'registros', 'config', 'aios'];
  const telas = [['profile.php', 1], ['users.php?page=woso-guarda-2fa', 3], ['admin.php?page=woso-desempenho', 2],
    ...SECOES.map(s => [`admin.php?page=woso-guarda&tab=${s}`, 1])];
  for (const [t, minimo] of telas) {
    erros.length = 0;
    await p.goto(`${U}/wp-admin/${t}`, { waitUntil: 'load' });
    const r = await p.evaluate(async () => {
      const bruto = await (await fetch(location.href, { credentials: 'include' })).text();
      const semScripts = bruto.replace(/<script\b[\s\S]*?<\/script>/gi, '').replace(/<template\b[\s\S]*?<\/template>/gi, '');
      return { html: (semScripts.match(/<form[\s>]/gi) || []).length, dom: document.forms.length,
        fatal: /Fatal error|There has been a critical error|Erro crítico/.test(document.body.innerText) };
    });
    caso(`tela ${t}: ${r.dom} formulário(s) no DOM = ${r.html} no HTML (mínimo ${minimo}), sem erro`, r.html === r.dom && r.dom >= minimo && !r.fatal && erros.length === 0, JSON.stringify(r) + ' ' + erros.join(' | '));
  }

  // Desempenho: salvar configurações
  await p.goto(`${U}/wp-admin/admin.php?page=woso-desempenho`, { waitUntil: 'load' });
  await Promise.all([p.waitForNavigation({ waitUntil: 'load' }), p.evaluate(() => [...document.querySelectorAll('button')].find(b => /Salvar configurações/.test(b.textContent)).click())]);
  caso('Desempenho: salvar configurações volta com aviso de sucesso', await p.evaluate(() => !!document.querySelector('.notice-success, .updated')) && /woso-desempenho/.test(p.url()), p.url());
  await p.type('input[name="url"]', '/');
  await Promise.all([p.waitForNavigation({ waitUntil: 'load' }), p.evaluate(() => [...document.querySelectorAll('button')].find(b => /Limpar cache desta página/.test(b.textContent)).click())]);
  caso('Desempenho: limpar cache de uma página responde com aviso', await p.evaluate(() => !!document.querySelector('.notice')) && /woso-desempenho/.test(p.url()), p.url());

  // Segurança (painel 2.0): travado até o código; liberar pela barra; bloquear e liberar IP; chave liga/desliga de
  // verdade (clique no rótulo); confirmação nos botões perigosos; filtro de tabela; fotos de cada seção (WOSO_FOTOS).
  const dialogos = [];
  p.on('dialog', d => { dialogos.push(d.message()); d.accept(); });
  await p.goto(`${U}/wp-admin/admin.php?page=woso-guarda&tab=bloqueios`, { waitUntil: 'load' });
  caso('Segurança: travado, formulários desabilitados até o código', await p.evaluate(() => !!document.querySelector('fieldset[disabled]') && /Edição travada/.test(document.body.innerText)));
  const enviar = async (op, campos) => {
    await p.evaluate((op, campos) => { const f = [...document.forms].find(f => f.querySelector(`input[name=op][value=${op}]`));
      for (const [k, val] of Object.entries(campos)) { const i = f.querySelector(`[name="${k}"]`); if (i) i.value = val; } f.dataset.alvo = '1'; }, op, campos);
    await Promise.all([p.waitForNavigation({ waitUntil: 'load' }), p.evaluate(() => document.querySelector('form[data-alvo] button').click())]);
    return new URL(p.url()).searchParams.get('woso_msg');
  };
  let m = await enviar('desbloquear', { codigo: totp(SEGREDO, 1) });
  caso('Segurança: código 2FA na barra libera a edição', m === 'liberado' && await p.evaluate(() => !document.querySelector('fieldset[disabled]') && /Edição liberada/.test(document.body.innerText)), m);
  m = await enviar('banir', { ip: '5.5.44.44', horas: '2' });
  caso('Segurança: bloquear IP: pedido enviado', m === 'enviado', m);
  m = await enviar('liberar', { rede: '5.5.45.0/24', nota: 'teste navegador' });
  caso('Segurança: liberar IP em seguida, sem pedir o código de novo', m === 'enviado', m);
  const fila = dc('cat /var/log/woso/guarda-pedidos.log');
  caso('Segurança: os dois pedidos chegaram à fila do servidor', /"tipo":"banir"/.test(fila) && /"tipo":"liberar"/.test(fila), fila.slice(-200));
  await p.goto(`${U}/wp-admin/admin.php?page=woso-guarda&tab=firewall`, { waitUntil: 'load' });
  const antesFeed = await p.$eval('#woso-o-feeds-off-', e => e.checked);
  await p.click('label.woso-sw:has(#woso-o-feeds-off-)');
  const marcado = await p.$eval('#woso-o-feeds-off-', e => e.checked);
  const destaque = await p.evaluate(() => document.querySelector('#woso-o-feeds-off-').closest('form').classList.contains('alterado'));
  await Promise.all([p.waitForNavigation({ waitUntil: 'load' }), p.evaluate(() => document.querySelector('#woso-o-feeds-off-').closest('form').querySelector('.woso-acoes button').click())]);
  const salvo = wp(`eval 'echo WOSO_Guarda::opcao("feeds_off");'`).trim();
  caso('Segurança: clicar na chave liga/desliga, marca o cartão como alterado e salva', antesFeed === false && marcado === true && destaque && salvo === '1'
    && new URL(p.url()).searchParams.get('woso_msg') === 'salvo', JSON.stringify({ antesFeed, marcado, destaque, salvo, url: p.url() }));
  wp(`eval 'WOSO_Guarda::salvar_opcoes(array("feeds_off" => 0), 1);'`);
  await p.goto(`${U}/wp-admin/admin.php?page=woso-guarda&tab=config`, { waitUntil: 'load' });
  await p.evaluate(() => { const b = [...document.querySelectorAll('button[data-confirmar]')].find(b => /Trocar o sal agora/.test(b.textContent)); b.closest('form').dataset.alvo = '1'; });
  await Promise.all([p.waitForNavigation({ waitUntil: 'load' }), p.click('form[data-alvo] button')]);
  caso('Segurança: botão perigoso pede confirmação antes (trocar o sal)', dialogos.some(d => /derruba todas as sessões/.test(d)) && new URL(p.url()).searchParams.get('woso_msg') === 'enviado', dialogos.join(' | '));
  await p.goto(`${U}/wp-admin/admin.php?page=woso-guarda&tab=aios`, { waitUntil: 'load' });
  await p.goto(`${U}/wp-admin/admin.php?page=woso-guarda&tab=registros`, { waitUntil: 'load' });
  const filtro = await p.evaluate(async () => { const i = document.querySelector('[data-filtra]'); if (!i) return null; const t = document.getElementById(i.dataset.filtra);
    const total = t.querySelectorAll('tbody tr').length; i.value = 'zzz-nada-zzz'; i.dispatchEvent(new Event('input')); const vis = [...t.querySelectorAll('tbody tr')].filter(r => r.style.display !== 'none').length;
    i.value = ''; i.dispatchEvent(new Event('input')); return { total, vis }; });
  caso('Segurança: filtro de tabela esconde e mostra linhas', filtro && filtro.total > 0 && filtro.vis === 0, JSON.stringify(filtro));
  if (process.env.WOSO_FOTOS) {
    for (const [larg, nome] of [[1300, 'desk'], [420, 'cel']]) {
      await p.setViewport({ width: larg, height: 900 });
      for (const s of SECOES) {
        await p.goto(`${U}/wp-admin/admin.php?page=woso-guarda&tab=${s}`, { waitUntil: 'load' });
        await p.screenshot({ path: `${process.env.WOSO_FOTOS}/${nome}-${s}.png`, fullPage: true });
      }
    }
    await p.setViewport({ width: 1300, height: 900 });
  }

  // 2FA: trocar a chave pela página nova e confirmar
  await espera(31000);                                  // o código do passo anterior já foi usado (antirreplay)
  await p.goto(`${U}/wp-admin/users.php?page=woso-guarda-2fa`, { waitUntil: 'load' });
  const submeter = async (acao, codigo) => {
    await p.evaluate((acao, codigo) => { const f = [...document.forms].find(f => f.querySelector(`input[name=acao][value=${acao}]`)); const i = f.querySelector('[name=codigo]'); if (i) i.value = codigo; f.dataset.alvo2 = '1'; }, acao, codigo);
    await Promise.all([p.waitForNavigation({ waitUntil: 'load' }), p.evaluate(() => document.querySelector('form[data-alvo2] button').click())]);
    return new URL(p.url()).searchParams.get('woso_2fa');
  };
  m = await submeter('iniciar', totp(SEGREDO, 1));
  caso('2FA: gerar chave nova com o código atual', m === 'pendente', m + ' ' + p.url());
  const nova = await p.evaluate(() => { const c = [...document.querySelectorAll('code')].find(c => /^[A-Z2-7 ]{30,}$/.test(c.textContent.trim())); return c ? c.textContent.replace(/\s/g, '') : ''; });
  caso('2FA: a chave nova aparece na tela', nova.length === 32, nova.length);
  // QR code: lê o SVG da tela com um leitor independente e confere que é o endereço otpauth da MESMA chave
  const qr = await p.evaluate(() => { const s = document.querySelector('svg[aria-label^="QR"]'); if (!s) return null;
    const lado = Number(s.getAttribute('viewBox').split(' ')[2]); const pts = [...s.querySelector('path').getAttribute('d').matchAll(/M(\d+) (\d+)h1v1h-1z/g)].map(m => [Number(m[1]), Number(m[2])]);
    const r = s.getBoundingClientRect(); return { lado, pts, visivel: r.width >= 200 && r.height >= 200 }; });
  let lido = null;
  if (qr) { const esc = 6, L = qr.lado * esc, px = new Uint8ClampedArray(L * L * 4).fill(255);
    for (const [x, y] of qr.pts) for (let dy = 0; dy < esc; dy++) for (let dx = 0; dx < esc; dx++) { const i = ((y * esc + dy) * L + x * esc + dx) * 4; px[i] = px[i + 1] = px[i + 2] = 0; }
    const r = jsQR(px, L, L); lido = r ? r.data : null; }
  caso('2FA: QR code visível na tela e lido como o endereço otpauth da mesma chave', !!qr && qr.visivel && !!lido && lido.startsWith('otpauth://totp/') && lido.includes('secret=' + nova + '&'), String(lido).slice(0, 80));
  m = await submeter('confirmar', totp(b32(nova)));
  const cod = await p.evaluate(() => (document.body.innerText.match(/\b[A-HJ-NP-Z2-9]{10}\b/g) || []).length);
  caso('2FA: confirmar com o código da chave nova ativa e mostra 8 códigos de emergência', m === 'ativado' && cod === 8, `${m} ${cod}`);
  caso('admin: nenhuma tela com erro de JavaScript nas ações', erros.length === 0, erros.join(' | '));

  // Login do WP OpenSentinel (fase 5: AIOS desligado, nginx atende o endereço secreto) em DUAS telas, como no AIOS:
  // usuário, senha e Turnstile na 1ª (o gerenciador de senha preenche sem atrapalhar); o código numa 2ª tela.
  const sh = c => execSync(c, { cwd: LAB, env: { ...process.env, MSYS_NO_PATHCONV: '1' }, shell: 'bash', stdio: ['ignore', 'pipe', 'ignore'] }).toString();
  sh(`SAIDA=gaveta/nginx/snippets SEM_NGINX=1 ../../host/usr/local/sbin/woso-guarda-segredos --modo guarda; docker compose exec -T nginx sh -c 'nginx -t -q && nginx -s reload'`);
  wp('plugin deactivate all-in-one-wp-security-and-firewall');
  modoGuarda = true;
  const ctx = await browser.createBrowserContext();
  const q = await ctx.newPage();
  await q.setViewport({ width: 1300, height: 900 });
  await q.goto(`${U}/${ENV.LAB_SLUG}/`, { waitUntil: 'load' });
  await q.waitForFunction(() => { const w = document.querySelector('.cf-turnstile'); return w && w.getBoundingClientRect().height > 40; }, { timeout: 20000 }).catch(() => null);
  await espera(1500);
  const t1 = await q.evaluate(() => { const f = document.getElementById('loginform'), w = document.querySelector('.cf-turnstile');  // o iframe fica num shadow DOM: mede o bloco
    const rf = f.getBoundingClientRect(), cs = getComputedStyle(f), dentro = rf.width - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight);
    return { url: location.pathname, codigo: !!document.querySelector('[name=woso_codigo_2fa]'), user: !!document.querySelector('#user_login'), pwd: !!document.querySelector('#user_pass'),
      ts: w ? Math.round(w.getBoundingClientRect().width) : 0, alto: w ? Math.round(w.getBoundingClientRect().height) : 0, vaza: w ? w.scrollWidth > w.clientWidth + 1 : true, dentro: Math.round(dentro), sobra: w ? Math.round(rf.right - w.getBoundingClientRect().right) : -1 }; });
  caso('login 1ª tela: usuário e senha, sem o campo do 2FA', t1.url === '/wp-login.php' && t1.user && t1.pwd && !t1.codigo, JSON.stringify(t1));
  caso('login 1ª tela: Turnstile cabe na caixa (sem vazar para fora)', t1.ts >= 300 && t1.ts <= t1.dentro && t1.sobra >= 0 && t1.alto >= 60 && !t1.vaza, JSON.stringify(t1));
  if (process.env.WOSO_FOTOS) await q.screenshot({ path: `${process.env.WOSO_FOTOS}/login-1.png` });
  await q.type('#user_login', 'adminlab'); await q.type('#user_pass', ENV.LAB_ADMIN_SENHA);
  await q.waitForFunction(() => (document.querySelector('[name="cf-turnstile-response"]') || {}).value, { timeout: 20000 }).catch(() => null);
  await Promise.all([q.waitForNavigation({ waitUntil: 'load' }), q.click('#wp-submit')]);
  const t2 = await q.evaluate(() => ({ url: location.search, codigo: !!document.querySelector('[name=woso_codigo_2fa]'), pwd: !!document.querySelector('[name=pwd]'), foco: document.activeElement && document.activeElement.name }));
  caso('login 2ª tela: só o código, com o foco nele', /action=woso_2fa/.test(t2.url) && t2.codigo && !t2.pwd && t2.foco === 'woso_codigo_2fa', JSON.stringify(t2));
  if (process.env.WOSO_FOTOS) await q.screenshot({ path: `${process.env.WOSO_FOTOS}/login-2.png` });
  await q.type('[name=woso_codigo_2fa]', '000000');
  await Promise.all([q.waitForNavigation({ waitUntil: 'load' }), q.click('#loginform [type=submit]')]);
  caso('login 2ª tela: código errado mostra erro e continua na tela', await q.evaluate(() => /código incorreto/.test(document.body.innerText) && !!document.querySelector('[name=woso_codigo_2fa]')));
  await espera(31000);                                  // o código do passo anterior já foi usado na confirmação (antirreplay)
  await q.type('[name=woso_codigo_2fa]', totp(b32(nova)));
  await Promise.all([q.waitForNavigation({ waitUntil: 'load' }), q.click('#loginform [type=submit]')]);
  caso('login 2ª tela: código certo entra no painel', q.url().includes('/wp-admin/'), q.url());
  await ctx.close();
} finally {
  if (modoGuarda) {
    execSync(`SAIDA=gaveta/nginx/snippets SEM_NGINX=1 ../../host/usr/local/sbin/woso-guarda-segredos --modo aios; docker compose exec -T nginx sh -c 'nginx -t -q && nginx -s reload'`, { cwd: LAB, env: { ...process.env, MSYS_NO_PATHCONV: '1' }, shell: 'bash', stdio: 'ignore' });
    wp('plugin activate all-in-one-wp-security-and-firewall');
  }
  await browser.disconnect(); await chrome.kill();
  dc(`rm -f /var/www/html/wp-content/mu-plugins/zz-teste-navegador.php`, 'root');
  wp(`eval 'foreach (array("woso_guarda_totp","woso_guarda_totp_pendente","woso_guarda_totp_passo","woso_guarda_emergencia") as $m) delete_user_meta(1,$m);'`);
}
console.log('RESULTADO: ' + (falhas === 0 ? 'todos os casos passaram' : `${falhas} caso(s) falharam`));
process.exit(falhas ? 1 : 0);
