# WebCheck Pro

Ferramenta de segurança para sites de pequenas empresas.
Python é a cabeça (painel, relatórios), C é o músculo (varredura rápida).

## Fases
1. **Motor em C** — scanner de portas TCP com threads (`scanner.c`) ✅ testado
2. **Coleta em Python** — cabeçalhos HTTP e TLS (`coleta.py`)
3. **Relatório em linguagem simples** — nota 0–100, conceito A–E,
   problemas por gravidade e como corrigir (`relatorio.py`)
4. Painel web
5. Assinatura e clientes

## Testar
```bash
gcc -O2 -pthread -o scanner scanner.c
python3 coleta.py https://example.com
python3 relatorio.py https://example.com
```

O relatório gera `relatorio-<site>.html` — abra no navegador.

Pra incluir a varredura de portas do scanner em C no relatório:
```bash
python3 relatorio.py https://seusite.com.br --portas
```

> Varra apenas sistemas seus ou com autorização por escrito.
> `scanme.nmap.org` é o alvo público autorizado do projeto Nmap.
