/*
 * WebCheck Pro — motor de varredura em C (fase 1)
 * Scanner de portas TCP rápido, com threads.
 *
 * Uso: ./scanner <host> [porta_inicio] [porta_fim]
 * Ex.: ./scanner scanme.nmap.org 1 1024
 *
 * ATENÇÃO: varra apenas sistemas seus ou com autorização por escrito.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <fcntl.h>
#include <errno.h>

#define MAX_THREADS 100
#define TIMEOUT_MS 800

static char host_global[256];
static int porta_atual;
static int porta_fim_global;
static pthread_mutex_t trava = PTHREAD_MUTEX_INITIALIZER;

static const char *nome_servico(int porta) {
    switch (porta) {
        case 21: return "FTP";
        case 22: return "SSH";
        case 23: return "Telnet";
        case 25: return "SMTP";
        case 53: return "DNS";
        case 80: return "HTTP";
        case 110: return "POP3";
        case 143: return "IMAP";
        case 443: return "HTTPS";
        case 445: return "SMB";
        case 3306: return "MySQL";
        case 3389: return "RDP";
        case 5432: return "PostgreSQL";
        case 6379: return "Redis";
        case 8080: return "HTTP-Alt";
        case 8443: return "HTTPS-Alt";
        case 27017: return "MongoDB";
        default: return "-";
    }
}

static int porta_aberta(const char *ip, int porta) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) return 0;

    struct sockaddr_in alvo;
    memset(&alvo, 0, sizeof(alvo));
    alvo.sin_family = AF_INET;
    alvo.sin_port = htons(porta);
    inet_pton(AF_INET, ip, &alvo.sin_addr);

    /* socket não-bloqueante + select = timeout controlado */
    int flags = fcntl(sock, F_GETFL, 0);
    fcntl(sock, F_SETFL, flags | O_NONBLOCK);

    int r = connect(sock, (struct sockaddr *)&alvo, sizeof(alvo));
    if (r == 0) { close(sock); return 1; }
    if (errno != EINPROGRESS) { close(sock); return 0; }

    fd_set conjunto;
    FD_ZERO(&conjunto);
    FD_SET(sock, &conjunto);
    struct timeval tv = { TIMEOUT_MS / 1000, (TIMEOUT_MS % 1000) * 1000 };
    r = select(sock + 1, NULL, &conjunto, NULL, &tv);
    if (r <= 0) { close(sock); return 0; }

    int erro = 0;
    socklen_t tam = sizeof(erro);
    getsockopt(sock, SOL_SOCKET, SO_ERROR, &erro, &tam);
    close(sock);
    return erro == 0;
}

static void *trabalhador(void *arg) {
    const char *ip = (const char *)arg;
    while (1) {
        pthread_mutex_lock(&trava);
        int porta = porta_atual++;
        pthread_mutex_unlock(&trava);
        if (porta > porta_fim_global) break;
        if (porta_aberta(ip, porta)) {
            pthread_mutex_lock(&trava);
            printf("[ABERTA] %d/tcp  %s\n", porta, nome_servico(porta));
            fflush(stdout);
            pthread_mutex_unlock(&trava);
        }
    }
    return NULL;
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        printf("Uso: %s <host> [porta_inicio] [porta_fim]\n", argv[0]);
        printf("Ex.: %s scanme.nmap.org 1 1024\n", argv[0]);
        return 1;
    }
    strncpy(host_global, argv[1], sizeof(host_global) - 1);
    int inicio = argc > 2 ? atoi(argv[2]) : 1;
    porta_fim_global = argc > 3 ? atoi(argv[3]) : 1024;
    porta_atual = inicio;

    struct hostent *h = gethostbyname(host_global);
    if (!h) {
        printf("Erro: nao consegui resolver %s\n", host_global);
        return 1;
    }
    char ip[64];
    inet_ntop(AF_INET, h->h_addr_list[0], ip, sizeof(ip));

    printf("WebCheck Pro — varrendo %s (%s), portas %d-%d\n",
           host_global, ip, inicio, porta_fim_global);
    printf("Lembrete: varra apenas sistemas seus ou autorizados.\n\n");

    pthread_t threads[MAX_THREADS];
    for (int i = 0; i < MAX_THREADS; i++)
        pthread_create(&threads[i], NULL, trabalhador, ip);
    for (int i = 0; i < MAX_THREADS; i++)
        pthread_join(threads[i], NULL);

    printf("\nVarredura concluida.\n");
    return 0;
}
