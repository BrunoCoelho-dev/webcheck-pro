#!/usr/bin/env python3
"""WebCheck Pro — fase 3: relatório em linguagem simples.

Junta a coleta em Python (fase 2) e, se pedido, o scanner em C (fase 1),
calcula uma nota de 0 a 100 e gera um relatório HTML que o dono da
empresa entende: o que está errado, por que importa e o que corrigir
primeiro.

Uso:
    python3 relatorio.py https://exemplo.com.br
    python3 relatorio.py https://exemplo.com.br --portas

A opção --portas roda o ./scanner (compile antes com
gcc -O2 -pthread -o scanner scanner.c). Varra apenas sistemas seus
ou com autorização por escrito.
"""
import argparse
import html
import os
import re
import subprocess
import sys
from datetime import datetime
from urllib.parse import urlparse

from coleta import analisar

PESO = {"alta": 12, "media": 6, "baixa": 3, "info": 0}
ORDEM = {"alta": 0, "media": 1, "baixa": 2, "info": 3}

# Portas abertas que merecem atenção, com a explicação pro dono da loja.
PORTAS_RISCO = {
    21: ("alta", "FTP aberto: transferência de arquivos sem criptografia; "
                 "senha pode ser interceptada. Prefira SFTP."),
    23: ("alta", "Telnet aberto: acesso remoto sem criptografia. "
                 "Desligue e use SSH."),
    445: ("alta", "SMB aberto pra internet: compartilhamento de arquivos "
                  "exposto é alvo clássico de ransomware."),
    3306: ("alta", "MySQL aberto pra internet: o banco de dados não deve "
                   "ficar acessível de fora."),
    3389: ("alta", "RDP aberto pra internet: área de trabalho remota "
                   "exposta sofre tentativa de senha o tempo todo."),
    5432: ("alta", "PostgreSQL aberto pra internet: o banco de dados não "
                   "deve ficar acessível de fora."),
    6379: ("alta", "Redis aberto pra internet: geralmente sem senha, "
                   "expõe os dados guardados nele."),
    27017: ("alta", "MongoDB aberto pra internet: expõe o banco de dados "
                    "direto pra fora."),
    25: ("media", "SMTP aberto: confira se o servidor não está enviando "
                   "spam em nome da empresa."),
    8080: ("media", "Porta 8080 aberta: geralmente é painel ou sistema "
                    "interno; confira se precisa ficar exposto."),
    8443: ("media", "Porta 8443 aberta: geralmente é painel administrativo; "
                    "confira se precisa ficar exposto."),
}


def rodar_scanner(host: str, inicio: int = 1, fim: int = 1024) -> list:
    """Roda o scanner em C e devolve [{'porta': int, 'servico': str}]."""
    if not os.path.exists("./scanner"):
        raise FileNotFoundError(
            "scanner não encontrado. Compile antes: "
            "gcc -O2 -pthread -o scanner scanner.c")
    saida = subprocess.run(
        ["./scanner", host, str(inicio), str(fim)],
        capture_output=True, text=True, timeout=300)
    portas = []
    for linha in saida.stdout.splitlines():
        m = re.match(r"\[ABERTA\]\s+(\d+)/tcp\s+(\S+)", linha.strip())
        if m:
            portas.append({"porta": int(m.group(1)), "servico": m.group(2)})
    return sorted(portas, key=lambda p: p["porta"])


def montar_achados(resultado: dict, portas: list) -> list:
    """Transforma coleta + portas numa lista única de problemas."""
    achados = []
    if not resultado.get("https"):
        achados.append({
            "item": "Site sem HTTPS", "gravidade": "alta",
            "descricao": "Os dados entre o cliente e o site trafegam sem "
                         "criptografia e o navegador mostra 'não seguro'.",
            "correcao": "Instalar certificado TLS (grátis via Let's "
                        "Encrypt) e redirecionar tudo pra HTTPS.",
        })
    tls = resultado.get("tls") or {}
    if resultado.get("https") and tls.get("erro"):
        achados.append({
            "item": "Não foi possível verificar o certificado TLS", "gravidade": "media",
            "descricao": f"A verificação do certificado falhou: "
                         f"{tls['erro']}",
            "correcao": "Verificar a instalação e a validade do certificado.",
        })
    elif tls.get("dias_restantes") is not None:
        dias = tls["dias_restantes"]
        if dias < 0:
            achados.append({
                "item": "Certificado TLS vencido", "gravidade": "alta",
                "descricao": "O certificado venceu; o navegador bloqueia "
                             "o site com aviso de segurança.",
                "correcao": "Renovar o certificado imediatamente e ativar "
                            "a renovação automática.",
            })
        elif dias <= 30:
            achados.append({
                "item": "Certificado TLS perto de vencer",
                "gravidade": "media",
                "descricao": f"Faltam {dias} dias pra vencer "
                             f"({tls.get('valido_ate', '')}).",
                "correcao": "Renovar agora e ativar a renovação automática.",
            })
        if tls.get("versao") in ("TLSv1", "TLSv1.1"):
            achados.append({
                "item": "TLS antigo em uso", "gravidade": "media",
                "descricao": f"O site aceita {tls['versao']}, versão "
                             "considerada insegura.",
                "correcao": "Desativar TLS 1.0/1.1 e manter só TLS 1.2+.",
            })
    for cab in resultado.get("cabecalhos", []):
        if cab["status"] != "ok":
            achados.append({
                "item": cab["item"], "gravidade": cab["gravidade"],
                "descricao": cab["descricao"], "correcao": cab["correcao"],
            })
    for porta in portas:
        risco = PORTAS_RISCO.get(porta["porta"])
        if risco:
            gravidade, descricao = risco
            achados.append({
                "item": f"Porta {porta['porta']}/tcp aberta "
                        f"({porta['servico']})",
                "gravidade": gravidade, "descricao": descricao,
                "correcao": "Fechar no firewall ou restringir o acesso "
                            "apenas a quem precisa.",
            })
    return sorted(achados, key=lambda a: ORDEM[a["gravidade"]])


def calcular_nota(achados: list) -> int:
    nota = 100 - sum(PESO[a["gravidade"]] for a in achados)
    return max(0, nota)


def conceito(nota: int) -> tuple:
    if nota >= 90:
        return "A", "risco baixo"
    if nota >= 75:
        return "B", "risco baixo"
    if nota >= 60:
        return "C", "risco médio"
    if nota >= 40:
        return "D", "risco alto"
    return "E", "risco crítico"


def gerar_html(resultado: dict, portas: list, achados: list,
               nota: int) -> str:
    letra, risco = conceito(nota)
    cor = {"A": "#2ecc71", "B": "#27ae60", "C": "#f39c12",
           "D": "#e67e22", "E": "#e74c3c"}[letra]
    tls = resultado.get("tls") or {}
    linhas_portas = "".join(
        f"<tr><td>{p['porta']}/tcp</td><td>{html.escape(p['servico'])}</td></tr>"
        for p in portas) or "<tr><td colspan='2'>Nenhuma porta varrida</td></tr>"
    blocos = ""
    for a in achados:
        blocos += f"""
        <div class="achado {a['gravidade']}">
          <h3>{html.escape(a['item'])}
              <span class="selo">{a['gravidade'].upper()}</span></h3>
          <p>{html.escape(a['descricao'])}</p>
          <p class="correcao"><strong>Como corrigir:</strong>
             {html.escape(a['correcao'] or '')}</p>
        </div>"""
    if not achados:
        blocos = "<p>Nenhum problema encontrado nesta análise. 🎉</p>"
    agora = datetime.now().strftime("%d/%m/%Y %H:%M")
    return f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<title>WebCheck Pro — {html.escape(resultado['url'])}</title>
<style>
body{{font-family:system-ui,sans-serif;background:#0d0d0f;color:#eee;
     max-width:820px;margin:0 auto;padding:24px}}
.nota{{font-size:72px;font-weight:800;color:{cor}}}
.achado{{background:#17171c;border-left:6px solid #888;border-radius:8px;
        padding:14px 18px;margin:14px 0}}
.achado.alta{{border-color:#e74c3c}} .achado.media{{border-color:#f39c12}}
.achado.baixa{{border-color:#3498db}}
.selo{{font-size:12px;background:#26262e;padding:2px 8px;border-radius:10px}}
table{{border-collapse:collapse}} td{{padding:6px 14px 6px 0}}
.rodape{{color:#888;font-size:13px;margin-top:32px}}
</style></head><body>
<h1>WebCheck Pro</h1>
<p>Relatório de segurança de <strong>{html.escape(resultado['url'])}</strong>
   · {agora}</p>
<p><span class="nota">{nota}</span> / 100 &nbsp; conceito
   <strong>{letra}</strong> — {risco}</p>
<p>HTTPS: {"sim" if resultado.get("https") else "não"} ·
   TLS: {html.escape(str(tls.get("versao", "-")))} ·
   certificado válido até {html.escape(str(tls.get("valido_ate", "-")))}
   ({tls.get("dias_restantes", "-")} dias)</p>
<h2>Problemas encontrados ({len(achados)})</h2>
{blocos}
<h2>Portas abertas</h2>
<table>{linhas_portas}</table>
<p class="rodape">Análise automática do WebCheck Pro. Ela cobre
configurações comuns e não substitui um teste de invasão completo.
Varredura feita apenas em sistema próprio ou autorizado.</p>
</body></html>"""


def main():
    parser = argparse.ArgumentParser(description="WebCheck Pro — relatório")
    parser.add_argument("url")
    parser.add_argument("--portas", action="store_true",
                        help="também varre portas com o scanner em C")
    args = parser.parse_args()

    resultado = analisar(args.url)
    host = urlparse(resultado["url_final"]).hostname
    portas = []
    if args.portas and host:
        print(f"Varrendo portas de {host} (só sistema seu ou autorizado)...")
        portas = rodar_scanner(host)
    achados = montar_achados(resultado, portas)
    nota = calcular_nota(achados)
    letra, risco = conceito(nota)

    nome = re.sub(r"[^a-zA-Z0-9.-]", "_", host or "site")
    arquivo = f"relatorio-{nome}.html"
    with open(arquivo, "w", encoding="utf-8") as f:
        f.write(gerar_html(resultado, portas, achados, nota))

    print(f"\nWebCheck Pro — {resultado['url']}")
    print(f"Nota: {nota}/100 (conceito {letra}, {risco})")
    print(f"Problemas: {len(achados)}"
          + (f" · portas abertas: {len(portas)}" if args.portas else ""))
    for a in achados[:5]:
        print(f"  [{a['gravidade'].upper()}] {a['item']}")
    print(f"\nRelatório completo: {arquivo} (abra no navegador)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
