#!/usr/bin/env python3
"""WebCheck Pro — fase 4: painel web.

Cliente cola o endereço do site e recebe o relatório com nota,
sem terminal. Rode: python3 painel.py  →  http://localhost:5001
"""
import os
import re
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from datetime import datetime
from zoneinfo import ZoneInfo

from urllib.parse import urlparse

from flask import Flask, Response, jsonify, request

import coleta
import relatorio

app = Flask(__name__)
BANCO = "historico.db"


@app.after_request
def cabecalhos_seguranca(resposta):
    """O WebCheck Pro passa no próprio teste: envia os 6 cabeçalhos
    que a ferramenta cobra dos sites analisados."""
    resposta.headers["Strict-Transport-Security"] = (
        "max-age=31536000; includeSubDomains")
    resposta.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "connect-src 'self'; "
        "frame-ancestors 'self'; "
        "base-uri 'self'; "
        "form-action 'self'")
    resposta.headers["X-Frame-Options"] = "SAMEORIGIN"
    resposta.headers["X-Content-Type-Options"] = "nosniff"
    resposta.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resposta.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()")
    return resposta


def banco():
    con = sqlite3.connect(BANCO, timeout=10)
    con.execute("""CREATE TABLE IF NOT EXISTS analises (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT, nota INTEGER, conceito TEXT, problemas INTEGER,
        quando TEXT, dono TEXT)""")
    colunas = [c[1] for c in con.execute("PRAGMA table_info(analises)")]
    if "dono" not in colunas:  # banco antigo, sem dono: linhas velhas
        con.execute("ALTER TABLE analises ADD COLUMN dono TEXT")
    return con


# --- histórico privado -------------------------------------------------
# Antes, /historico devolvia as últimas análises de TODO MUNDO para
# qualquer visitante: quem testasse a própria loja aparecia na página
# de todo o grupo. Agora cada navegador tem um código próprio
# (cookie) e só enxerga as análises dele.
def dono_atual():
    dono = request.cookies.get("wc_dono", "")
    return dono if re.fullmatch(r"[0-9a-f]{32}", dono or "") else None


def garantir_dono(resposta):
    dono = dono_atual()
    if not dono:
        dono = secrets.token_hex(16)
        seguro = (request.is_secure or
                  request.headers.get("X-Forwarded-Proto") == "https")
        resposta.set_cookie("wc_dono", dono, max_age=60 * 60 * 24 * 180,
                            httponly=True, samesite="Lax", secure=seguro)
    return dono


# --- limite de uso -----------------------------------------------------
# Sem limite, uma pessoa só consegue travar o plano gratuito pedindo
# análises sem parar. 10 a cada 10 minutos por endereço é folgado
# para uso normal (com 2 trabalhadores, o teto real fica ~o dobro).
LIMITE, JANELA = 10, 600
_usos = defaultdict(deque)


def dentro_do_limite() -> bool:
    ip = (request.headers.get("X-Forwarded-For", "")
          .split(",")[0].strip() or request.remote_addr or "?")
    agora = time.monotonic()
    fila = _usos[ip]
    while fila and agora - fila[0] > JANELA:
        fila.popleft()
    if len(fila) >= LIMITE:
        return False
    fila.append(agora)
    return True

PAGINA = """<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>WebCheck Pro — segurança do seu site</title>
<style>
  * { box-sizing: border-box; margin: 0; font-family: system-ui, sans-serif; }
  body { background: radial-gradient(900px 500px at 50% -10%, rgba(230,30,40,.22), transparent 60%), #07090f; color: #e8ecf2; min-height: 100vh;
         display: flex; flex-direction: column; align-items: center;
         padding: 48px 20px; }
  .logo { font-size: 15px; letter-spacing: 4px; color: #fff; font-weight: 800;
          border: 1px solid #e61e28; padding: 8px 18px; border-radius: 30px;
          box-shadow: 0 0 24px rgba(230,30,40,.35); }
  .logo b { color: #e61e28; }
  h1 { font-size: clamp(30px, 6vw, 52px); text-align: center; margin: 14px 0 10px; }
  h1 span { color: #e61e28; }
  p.sub { color: #9aa5b5; text-align: center; max-width: 560px; line-height: 1.5; }
  form { display: flex; gap: 10px; width: min(640px, 100%); margin: 34px 0 8px; }
  input { flex: 1; background: #10141f; border: 1px solid #232a3d; color: #fff;
          border-radius: 14px; padding: 16px 18px; font-size: 17px; outline: none; }
  input:focus { border-color: #e61e28; }
  button { background: linear-gradient(135deg,#ff2a35,#b80f18); box-shadow: 0 8px 28px rgba(230,30,40,.4); transition: transform .15s; color: #fff; border: none; border-radius: 14px;
           padding: 16px 26px; font-size: 17px; font-weight: 700; cursor: pointer; }
  button:disabled { opacity: .5; }
  button:hover { transform: translateY(-2px); }
  .achado, .nota-box { transition: border-color .2s, transform .2s; }
  .achado:hover { transform: translateY(-2px); border-color: #39445e; }
  .nota { text-shadow: 0 0 34px rgba(61,220,132,.35); }
  .cards { display: flex; gap: 14px; width: min(760px,100%); margin-top: 44px; flex-wrap: wrap; }
  .card { flex: 1; min-width: 200px; background: #10141f; border: 1px solid #232a3d;
          border-radius: 16px; padding: 20px; }
  .card b { display: block; font-size: 16px; margin-bottom: 8px; }
  .card b span { color: #e61e28; }
  .card p { color: #9aa5b5; line-height: 1.55; font-size: 14px; }
  #resultado { width: min(760px, 100%); margin-top: 30px; }
  .nota-box { display: flex; gap: 22px; align-items: center; background: #10141f;
              border: 1px solid #232a3d; border-radius: 18px; padding: 26px; }
  .nota { font-size: 74px; font-weight: 800; line-height: 1; }
  .conceito { font-size: 20px; font-weight: 700; }
  .meta { color: #9aa5b5; margin-top: 6px; line-height: 1.5; }
  .achado { background: #10141f; border: 1px solid #232a3d; border-left: 5px solid #555;
            border-radius: 14px; padding: 18px 20px; margin-top: 14px; }
  .achado.alta { border-left-color: #e61e28; }
  .achado.media { border-left-color: #f5a623; }
  .achado.baixa { border-left-color: #37c8f5; }
  .achado b { font-size: 17px; }
  .selo { font-size: 11px; font-weight: 800; letter-spacing: 1px; padding: 3px 9px;
          border-radius: 20px; background: #232a3d; margin-left: 8px; }
  .achado p { color: #b9c2d0; margin-top: 8px; line-height: 1.5; }
  .correcao { color: #e8ecf2 !important; }
  .rodape { color: #5d6879; font-size: 13px; margin-top: 36px; text-align: center;
            max-width: 620px; line-height: 1.6; }
</style></head><body>
  <div class="logo">WEBCHECK <b>PRO</b></div>
  <h1>Seu site está <span>protegido?</span></h1>
  <p class="sub">Análise rápida de segurança para pequenas empresas:
     cabeçalhos, certificado e configurações expostas, com nota e
     o que corrigir em linguagem simples.</p>
  <form id="form">
    <input id="url" placeholder="www.suaempresa.com.br" autocomplete="off">
    <button id="botao" type="submit">Analisar</button>
  </form>
  <div id="resultado"></div>
  <div id="historico" style="width:min(760px,100%);margin-top:36px"></div>
  <div class="cards">
    <div class="card"><b><span>01</span> Nota de risco</b>
      <p>De 0 a 100, com conceito de A a E. Você sabe na hora onde seu site está.</p></div>
    <div class="card"><b><span>02</span> Linguagem simples</b>
      <p>Cada problema explicado sem tecniquês, com o passo pra corrigir.</p></div>
    <div class="card"><b><span>03</span> Relatório pronto</b>
      <p>Baixe o relatório completo e mande pra quem cuida do seu site.</p></div>
  </div>
  <h2 style="font-size:26px;margin:52px 0 6px;text-align:center">Planos</h2>
  <p style="color:#9aa5b5;text-align:center">Comece grátis. Pague só pelo monitoramento.</p>
  <div class="cards">
    <div class="card"><b>Análise avulsa</b>
      <p style="font-size:30px;color:#fff;font-weight:800;margin:6px 0">Grátis</p>
      <p>Nota de risco, problemas e correções na hora, com relatório pra baixar.</p></div>
    <div class="card" style="border-color:#e61e28;box-shadow:0 0 30px rgba(230,30,40,.25)">
      <b>Monitoramento <span>· recomendado</span></b>
      <p style="font-size:30px;color:#fff;font-weight:800;margin:6px 0">R$ 29<span style="font-size:15px;color:#9aa5b5">/mês</span></p>
      <p>Verificação semanal do seu site, alerta de certificado vencendo e relatório mensal.</p><a href="https://wa.me/5534996779760?text=Ol%C3%A1%20Bruno!%20Quero%20o%20plano%20Monitoramento%20do%20WebCheck%20Pro." target="_blank"
      style="display:block;text-align:center;margin-top:16px;background:linear-gradient(135deg,#ff2a35,#b80f18);color:#fff;padding:13px;border-radius:12px;text-decoration:none;font-weight:700">Quero este plano</a></div>
    <div class="card"><b>Consultoria</b>
      <p style="font-size:30px;color:#fff;font-weight:800;margin:6px 0">Sob consulta</p>
      <p>Correção dos problemas encontrados e orientação pra sua equipe.</p><a href="https://wa.me/5534996779760?text=Ol%C3%A1%20Bruno!%20Quero%20saber%20sobre%20a%20Consultoria%20do%20WebCheck%20Pro." target="_blank"
      style="display:block;text-align:center;margin-top:16px;background:linear-gradient(135deg,#ff2a35,#b80f18);color:#fff;padding:13px;border-radius:12px;text-decoration:none;font-weight:700">Quero este plano</a></div>
  </div>
  <p class="rodape">Análise automática de configurações públicas.
     Não substitui um teste de invasão completo.<br>
     <b style="color:#e8ecf2">WebCheck Pro</b> · feito por Bruno Moraes — segurança ofensiva</p>
<script>
const esc = v => String(v ?? '').replace(/[&<>"']/g,
  c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const form = document.getElementById('form');
const resultado = document.getElementById('resultado');
const botao = document.getElementById('botao');
form.addEventListener('submit', async e => {
  e.preventDefault();
  const url = document.getElementById('url').value.trim();
  if (!url) return;
  botao.disabled = true; botao.textContent = 'Analisando...';
  resultado.innerHTML = '';
  try {
    const r = await fetch('/analisar', {method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({url})});
    const d = await r.json();
    if (d.erro) { resultado.innerHTML = '<div class="achado alta"><b>Não consegui analisar</b><p>' + esc(d.erro) + '</p></div>'; return; }
    const cor = d.nota >= 80 ? '#3ddc84' : d.nota >= 60 ? '#f5a623' : '#e61e28';
    let html = '<div class="nota-box"><div class="nota" style="color:' + cor + '">' + d.nota +
      '</div><div><div class="conceito">Conceito ' + esc(d.conceito) + ' — ' + esc(d.risco) + '</div>' +
      '<div class="meta">' + esc(d.host) + '<br>HTTPS: ' + (d.https ? 'sim' : 'NÃO') +
      ' · TLS: ' + esc(d.tls.versao || '-') + ' · certificado até ' + esc(d.tls.valido_ate || '-') +
      ' (' + esc(d.tls.dias_restantes ?? '-') + ' dias)</div></div></div>';
    if (!d.achados.length) html += '<div class="achado"><b>Nenhum problema encontrado</b><p>Configurações básicas em dia.</p></div>';
    for (const a of d.achados) {
      const grav = ['alta','media','baixa'].includes(a.gravidade) ? a.gravidade : 'baixa';
      html += '<div class="achado ' + grav + '"><b>' + esc(a.item) + '</b>' +
        '<span class="selo">' + esc(a.gravidade.toUpperCase()) + '</span>' +
        '<p>' + esc(a.descricao) + '</p>' +
        (a.correcao ? '<p class="correcao"><b>Como corrigir:</b> ' + esc(a.correcao) + '</p>' : '') + '</div>';
    }
    html += '<a href="/relatorio?url=' + encodeURIComponent(url) +
      '" style="display:inline-block;margin-top:18px;background:#10141f;border:1px solid #e61e28;color:#fff;padding:14px 24px;border-radius:14px;text-decoration:none;font-weight:700">Baixar relatório</a>';
    resultado.innerHTML = html; carregarHistorico();
  } catch (err) {
    resultado.innerHTML = '<div class="achado alta"><b>Erro de conexão</b><p>Tenta de novo.</p></div>';
  } finally {
    botao.disabled = false; botao.textContent = 'Analisar';
  }
});
async function carregarHistorico() {
  const d = await (await fetch('/historico')).json();
  if (!d.length) return;
  let html = '<h2 style="font-size:19px;margin-bottom:12px">Análises recentes</h2>';
  for (const a of d) {
    const cor = a.nota >= 80 ? '#3ddc84' : a.nota >= 60 ? '#f5a623' : '#e61e28';
    html += '<div class="achado" style="display:flex;justify-content:space-between;align-items:center">' +
      '<div><b>' + esc(a.url) + '</b><p>' + esc(a.quando) + ' · ' + esc(a.problemas) + ' problema(s)</p></div>' +
      '<div style="font-size:30px;font-weight:800;color:' + cor + '">' + esc(a.nota) +
      '<span style="font-size:15px"> ' + esc(a.conceito) + '</span></div></div>';
  }
  document.getElementById('historico').innerHTML = html;
}
carregarHistorico();
</script></body></html>"""


@app.route("/")
def inicio():
    return PAGINA


@app.route("/analisar", methods=["POST"])
def analisar():
    url = (request.get_json(silent=True) or {}).get("url", "").strip()
    if not url:
        return jsonify({"erro": "Informe o endereço do site."}), 400
    if not dentro_do_limite():
        return jsonify({"erro": "Muitas análises seguidas. "
                                 "Espera uns minutos e tenta de novo."}), 429
    try:
        resultado = coleta.analisar(url)
    except coleta.UrlBloqueada as erro:
        return jsonify({"erro": str(erro)}), 400
    except Exception:
        return jsonify({"erro": "Não consegui acessar esse site. "
                                 "Confira o endereço e tente de novo."}), 400
    achados = relatorio.montar_achados(resultado, [])
    nota = relatorio.calcular_nota(achados)
    letra, risco = relatorio.conceito(nota)
    resposta = jsonify({
        "url_final": resultado["url_final"],
        "host": urlparse(resultado["url_final"]).hostname or resultado["url_final"],
        "https": resultado["https"],
        "tls": resultado["tls"],
        "achados": achados,
        "nota": nota,
        "conceito": letra,
        "risco": risco,
    })
    dono = garantir_dono(resposta)
    con = banco()
    con.execute("INSERT INTO analises"
                " (url, nota, conceito, problemas, quando, dono)"
                " VALUES (?, ?, ?, ?, ?, ?)",
                (urlparse(resultado["url_final"]).hostname
                 or resultado["url_final"], nota, letra, len(achados),
                 datetime.now(ZoneInfo("America/Sao_Paulo"))
                 .strftime("%d/%m/%Y %H:%M"), dono))
    con.commit(); con.close()
    return resposta


@app.route("/relatorio")
def baixar_relatorio():
    url = request.args.get("url", "").strip()
    if not url:
        return "Informe o site.", 400
    if not dentro_do_limite():
        return "Muitas análises seguidas. Espera uns minutos.", 429
    try:
        resultado = coleta.analisar(url)
    except coleta.UrlBloqueada as erro:
        return str(erro), 400
    except Exception:
        return "Não consegui acessar esse site.", 400
    achados = relatorio.montar_achados(resultado, [])
    nota = relatorio.calcular_nota(achados)
    pagina = relatorio.gerar_html(resultado, [], achados, nota)
    host = re.sub(r"[^a-zA-Z0-9.-]", "_",
                  urlparse(resultado["url_final"]).hostname or "site")
    return Response(pagina, mimetype="text/html", headers={
        "Content-Disposition": f"attachment; filename=relatorio-{host}.html"})


@app.route("/historico")
def historico():
    dono = dono_atual()
    if not dono:
        return jsonify([])
    con = banco()
    linhas = con.execute(
        "SELECT url, nota, conceito, problemas, quando FROM analises"
        " WHERE dono = ? ORDER BY id DESC LIMIT 20", (dono,)).fetchall()
    con.close()
    return jsonify([{"url": u, "nota": n, "conceito": c,
                     "problemas": p, "quando": q}
                    for u, n, c, p, q in linhas])


if __name__ == "__main__":
    porta = int(os.environ.get("PORT", "5001"))
    print(f"WebCheck Pro em http://localhost:{porta}  (Ctrl+C para parar)")
    app.run(host="0.0.0.0", port=porta)
