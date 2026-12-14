#!/usr/bin/env python3
"""WebCheck Pro — fase 2: coleta em Python.

Analisa um site: cabeçalhos de segurança, certificado TLS e
configurações expostas. Devolve achados com gravidade e a correção
em linguagem simples.

Uso: python3 coleta.py https://exemplo.com.br
"""
import json
import socket
import ssl
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

CABECALHOS = [
    ("Strict-Transport-Security", "alta",
     "Força o navegador a usar só HTTPS.",
     "Ativar HSTS no servidor (max-age de pelo menos 1 ano)."),
    ("Content-Security-Policy", "alta",
     "Controla de onde a página pode carregar scripts e protege contra XSS.",
     "Definir uma política CSP restritiva, começando em modo report-only."),
    ("X-Frame-Options", "media",
     "Impede que o site seja embutido em iframe de outro site (clickjacking).",
     "Enviar X-Frame-Options: SAMEORIGIN ou frame-ancestors na CSP."),
    ("X-Content-Type-Options", "media",
     "Impede o navegador de adivinhar o tipo do arquivo (MIME sniffing).",
     "Enviar X-Content-Type-Options: nosniff."),
    ("Referrer-Policy", "baixa",
     "Controla quanta informação da URL vaza para outros sites.",
     "Enviar Referrer-Policy: strict-origin-when-cross-origin."),
    ("Permissions-Policy", "baixa",
     "Controla acesso a câmera, microfone e localização pela página.",
     "Desligar recursos que o site não usa."),
]


def analisar_cabecalhos(resposta) -> list:
    achados = []
    for nome, gravidade, descricao, correcao in CABECALHOS:
        presente = nome in resposta.headers
        achados.append({
            "item": nome,
            "status": "ok" if presente else "ausente",
            "gravidade": gravidade if not presente else "info",
            "descricao": descricao,
            "correcao": None if presente else correcao,
        })
    servidor = resposta.headers.get("Server", "")
    if servidor and any(c.isdigit() for c in servidor):
        achados.append({
            "item": "Versão do servidor exposta",
            "status": "exposto", "gravidade": "baixa",
            "descricao": f"O cabeçalho Server revela: {servidor}",
            "correcao": "Remover a versão do cabeçalho Server.",
        })
    return achados


def analisar_tls(host: str) -> dict:
    contexto = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=8) as sock:
            with contexto.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                versao = tls.version()
        fim = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        fim = fim.replace(tzinfo=timezone.utc)
        dias = (fim - datetime.now(timezone.utc)).days
        return {"versao": versao, "dias_restantes": dias,
                "valido_ate": fim.strftime("%d/%m/%Y")}
    except Exception as erro:
        return {"erro": str(erro)}


def analisar(url: str) -> dict:
    if not url.startswith("http"):
        url = "https://" + url
    host = urlparse(url).hostname
    resposta = requests.get(url, timeout=15, allow_redirects=True,
                            headers={"User-Agent": "WebCheckPro/0.2"})
    resultado = {
        "url": url,
        "url_final": resposta.url,
        "status_http": resposta.status_code,
        "https": resposta.url.startswith("https://"),
        "cabecalhos": analisar_cabecalhos(resposta),
        "tls": analisar_tls(host) if host else {},
    }
    return resultado


def main():
    if len(sys.argv) < 2:
        print("Uso: python3 coleta.py https://exemplo.com.br")
        return 1
    resultado = analisar(sys.argv[1])
    print(json.dumps(resultado, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
