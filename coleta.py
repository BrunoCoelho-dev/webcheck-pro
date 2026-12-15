#!/usr/bin/env python3
"""WebCheck Pro — fase 2: coleta em Python.

Analisa um site: cabeçalhos de segurança, certificado TLS e
configurações expostas. Devolve achados com gravidade e a correção
em linguagem simples.

Uso: python3 coleta.py https://exemplo.com.br
"""
import ipaddress
import json
import socket
import ssl
import sys
from datetime import datetime, timezone
from urllib.parse import urljoin, urlparse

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


class UrlBloqueada(ValueError):
    """Endereço que a ferramenta pública não deve acessar."""


def _host_publico(host: str) -> bool:
    """True só se TODOS os IPs do host forem públicos (globais).

    Bloqueia loopback, rede privada, link-local (incl. o endereço de
    metadados de nuvem 169.254.169.254), CGNAT, multicast e reservados.
    Sem isso, qualquer visitante poderia usar o servidor do WebCheck
    para sondar endereços internos (SSRF).
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    if not infos:
        return False
    for info in infos:
        ip = info[4][0]
        try:
            if not ipaddress.ip_address(ip).is_global:
                return False
        except ValueError:
            return False
    return True


def validar_url(url: str) -> str:
    """Valida esquema, porta e destino; devolve a URL normalizada."""
    url = (url or "").strip()
    if "://" not in url:
        url = "https://" + url
    partes = urlparse(url)
    if partes.scheme not in ("http", "https"):
        raise UrlBloqueada("Só analiso endereços http ou https.")
    if partes.username or partes.password:
        raise UrlBloqueada("Endereço com usuário/senha não é aceito.")
    host = partes.hostname
    if not host:
        raise UrlBloqueada("Informe o endereço do site.")
    try:
        porta = partes.port
    except ValueError:
        raise UrlBloqueada("Porta inválida no endereço.")
    if porta not in (None, 80, 443):
        raise UrlBloqueada("Só analiso sites nas portas 80 e 443.")
    if not _host_publico(host):
        raise UrlBloqueada(
            "Esse endereço não é um site público acessível.")
    return url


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
    csp = resposta.headers.get("Content-Security-Policy", "")
    if csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp):
        achados.append({
            "item": "CSP permite script inline",
            "status": "fraco", "gravidade": "media",
            "descricao": "A política de segurança existe, mas permite "
                         "scripts embutidos na página ('unsafe-inline'), "
                         "o que reduz a proteção contra XSS.",
            "correcao": "Mover scripts para arquivos próprios e remover "
                        "'unsafe-inline'/'unsafe-eval' da CSP.",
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
    if not host or not _host_publico(host):
        return {"erro": "host não público"}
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
    url = validar_url(url)
    atual = url
    # Redirecionamentos na mão: cada destino é revalidado, para um
    # site público não redirecionar a ferramenta para um endereço
    # interno. stream=True + close() = só os cabeçalhos são lidos;
    # o corpo da página (que pode ser gigante) nunca é baixado.
    for _ in range(6):
        resposta = requests.get(
            atual, timeout=(5, 10), allow_redirects=False, stream=True,
            headers={"User-Agent": "WebCheckPro/0.3"})
        try:
            destino = resposta.headers.get("Location", "")
            if resposta.status_code in (301, 302, 303, 307, 308) and destino:
                atual = validar_url(urljoin(atual, destino))
                continue
            host = urlparse(atual).hostname
            return {
                "url": url,
                "url_final": atual,
                "status_http": resposta.status_code,
                "https": atual.startswith("https://"),
                "cabecalhos": analisar_cabecalhos(resposta),
                "tls": analisar_tls(host) if host else {},
            }
        finally:
            resposta.close()
    raise UrlBloqueada("Redirecionamentos demais nesse endereço.")


def main():
    if len(sys.argv) < 2:
        print("Uso: python3 coleta.py https://exemplo.com.br")
        return 1
    resultado = analisar(sys.argv[1])
    print(json.dumps(resultado, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
