// Confere o gerador de QR do WP OpenSentinel (WOSO_Guarda_QR, em woso-guarda.php) com um leitor independente (jsQR):
// gera a matriz no PHP (container php:8.3-cli, sem WordPress), desenha os pixels e lê de volta. Cobre as versões 1 a
// 10, bytes fora do ASCII e endereços otpauth fictícios. Precisa de: npm i jsqr (só para o teste; o plugin não usa).
// Uso: node teste_qr.mjs <raiz do repo>
import jsQR from 'jsqr';
import { execFileSync } from 'node:child_process';
import { writeFileSync, unlinkSync } from 'node:fs';
const RAIZ = process.argv[2];
const textos = ['A', 'HELLO WORLD', 'x'.repeat(14), 'y'.repeat(15), 'z'.repeat(26), 'a'.repeat(42), 'b'.repeat(62), 'c'.repeat(84), 'd'.repeat(106),
  'e'.repeat(122), 'f'.repeat(123), 'g'.repeat(152), 'h'.repeat(180), 'i'.repeat(181), 'j'.repeat(213), 'ação çãé ü €', 'https://exemplo.com.br/?a=1&b=%20x#y',
  'otpauth://totp/example.org%3Afixture-account?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=example.org&digits=6&period=30',
  'otpauth://totp/localhost%3Aadminlab?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=localhost&digits=6&period=30'];
for (let i = 0; i < 12; i++) textos.push(Array.from({ length: 20 + i * 15 }, (_, k) => String.fromCharCode(33 + (k * 7 + i * 13) % 90)).join(''));
writeFileSync(`${RAIZ}/.t-qr.json`, JSON.stringify(textos));
const php = `define("ABSPATH",1); $s=file_get_contents("/r/wordpress/mu-plugins/woso-guarda.php"); preg_match("/final class WOSO_Guarda_QR \{.*?\n\}\n/s",$s,$m); eval($m[0]);
$o=array(); foreach(json_decode(file_get_contents("/r/.t-qr.json"),true) as $t){ $o[]=WOSO_Guarda_QR::matriz($t); } $o[]=WOSO_Guarda_QR::matriz(str_repeat("k",214)); $o[]=WOSO_Guarda_QR::svg("teste"); echo json_encode($o);`;
const saida = JSON.parse(execFileSync('docker', ['run', '--rm', '-v', `${RAIZ}:/r:ro`, 'php:8.3-cli', 'php', '-r', php], { env: { ...process.env, MSYS_NO_PATHCONV: '1' }, maxBuffer: 1 << 26 }).toString());
unlinkSync(`${RAIZ}/.t-qr.json`);
let falhas = 0; const vistas = new Set();
const caso = (nome, ok, det = '') => { console.log((ok ? 'OK      ' : 'FALHOU  ') + nome + (ok ? '' : `  (${det})`)); if (!ok) falhas++; };
textos.forEach((t, i) => {
  const m = saida[i]; const n = m.length, esc = 6, borda = 4, lado = (n + 2 * borda) * esc;
  const px = new Uint8ClampedArray(lado * lado * 4).fill(255);
  for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (m[y][x]) for (let dy = 0; dy < esc; dy++) for (let dx = 0; dx < esc; dx++) {
    const p = (((y + borda) * esc + dy) * lado + (x + borda) * esc + dx) * 4; px[p] = px[p + 1] = px[p + 2] = 0; }
  const r = jsQR(px, lado, lado);
  const lido = r ? Buffer.from(r.binaryData).toString('utf8') : null;
  const v = (n - 17) / 4; vistas.add(v);
  caso(`versão ${String(v).padStart(2)} (${Buffer.byteLength(t)} bytes): lido igual`, lido === t, lido === null ? 'não leu' : lido.slice(0, 40));
});
caso('todas as versões de 1 a 10 foram exercitadas', [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].every(v => vistas.has(v)), [...vistas].sort((a, b) => a - b).join(','));
caso('texto grande demais (214 bytes) devolve null, sem erro', saida[textos.length] === null);
caso('SVG gerado', typeof saida[textos.length + 1] === 'string' && saida[textos.length + 1].startsWith('<svg') && saida[textos.length + 1].includes('<path'));
console.log('RESULTADO: ' + (falhas === 0 ? 'todos os casos passaram' : `${falhas} caso(s) falharam`));
process.exit(falhas ? 1 : 0);
