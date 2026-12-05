#!/usr/bin/env python3
"""
make_diag_patch.py -- génère des variantes DIAGNOSTIQUES de quics_load.c (client de charge) et de
s_server_quic.c (serveur) qui journalisent POURQUOI une tentative QUIC échoue.  Les fichiers
d'origine ne sont pas modifiés ; le format LOADCONN reste lisible par les scripts existants
(les champs ajoutés sont en fin de ligne, sous forme clé=valeur).

Client (quics_load_diag.c) -- ajoute à chaque ligne LOADCONN :
  conn=<0|1>        l'événement CONNECTED a eu lieu
  conn_ms=<ms|NA>   instant (ms depuis ConnectionStart) de CONNECTED
  hs_done=<0|1>     SHUTDOWN_COMPLETE.HandshakeCompleted
  close=<transport|peer|timeout|none>   origine du premier événement de fermeture observé
  tstatus=0x..      QUIC_STATUS de SHUTDOWN_INITIATED_BY_TRANSPORT (0 si absent)
  terr=0x..         ErrorCode (format fil) du même événement
  perr=0x..         ErrorCode de SHUTDOWN_INITIATED_BY_PEER (0 si absent)
  dur_ms=<ms>       durée de la tentative (ConnectionStart -> SHUTDOWN_COMPLETE)
  to=<0|1>          la temporisation du banc (LOAD_TIMEOUT_S) a expiré

Serveur (s_server_quic_diag.c) -- OPTIONNEL : sur SIGUSR1, écrit les compteurs de performance
globaux MsQuic (dont CONN_LOAD_REJECT, CONN_HANDSHAKE_FAIL, PKTS_DROPPED) dans
$QUIC_PERF_DUMP (défaut /tmp/quic_perf_counters.txt).  À envoyer avant et après chaque niveau.

Usage :  python3 make_diag_patch.py <dossier ctx_v3/patches> <dossier de sortie>
Le script vérifie que chaque ancre de remplacement existe EXACTEMENT une fois (sinon il échoue).
"""
import os, sys


def sub(s, old, new, label):
    n = s.count(old)
    if n != 1:
        sys.exit("ANCRE '%s' trouvée %d fois (attendu 1) : le fichier source n'est pas celui prévu." % (label, n))
    return s.replace(old, new)


def patch_client(s):
    s = sub(s, "typedef struct {\n    APP_CONNECTION_CTX Base;    /* DOIT rester le PREMIER membre : ClientSend / ClientStreamCallback recoivent &Base */\n    sem_t Done;\n} LOAD_CTX;",
"""typedef struct {
    APP_CONNECTION_CTX Base;    /* DOIT rester le PREMIER membre : ClientSend / ClientStreamCallback recoivent &Base */
    sem_t Done;
    /* --- DIAG : cause de fin de tentative --- */
    int Connected; double ConnectedMs;
    int HasTransport; uint32_t TStatus; uint64_t TErr;
    int HasPeer; uint64_t PErr;
    int HsDone; double ShutdownMs; int TimedOut; int FirstClose; /* 0 none, 1 transport, 2 peer */
} LOAD_CTX;

static double DiagElapsedMs(const struct timespec* A)
{
    struct timespec N; clock_gettime(CLOCK_MONOTONIC, &N);
    return (N.tv_sec - A->tv_sec) * 1000.0 + (N.tv_nsec - A->tv_nsec) / 1e6;
}""", "LOAD_CTX")

    s = sub(s, "typedef struct { long long TEndMs; int Ok; double HsMs, AppMs; unsigned long long Rx; } LOAD_REC;",
"""typedef struct { long long TEndMs; int Ok; double HsMs, AppMs; unsigned long long Rx;
                 int Connected; double ConnectedMs; int HasTransport; uint32_t TStatus; uint64_t TErr;
                 int HasPeer; uint64_t PErr; int HsDone; double ShutdownMs; int TimedOut; int FirstClose; } LOAD_REC;""",
            "LOAD_REC")

    # callback : CONNECTED
    s = sub(s, "    LOAD_CTX* L = (LOAD_CTX*)Context;\n    APP_CONNECTION_CTX* Ctx = &L->Base;\n    switch (Event->Type) {\n    case QUIC_CONNECTION_EVENT_CONNECTED: {\n        QUIC_STATISTICS Stats;",
"""    LOAD_CTX* L = (LOAD_CTX*)Context;
    APP_CONNECTION_CTX* Ctx = &L->Base;
    switch (Event->Type) {
    case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT:
        L->HasTransport = 1;
        L->TStatus = (uint32_t)Event->SHUTDOWN_INITIATED_BY_TRANSPORT.Status;
        L->TErr = (uint64_t)Event->SHUTDOWN_INITIATED_BY_TRANSPORT.ErrorCode;
        if (!L->FirstClose) L->FirstClose = 1;
        break;
    case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_PEER:
        L->HasPeer = 1;
        L->PErr = (uint64_t)Event->SHUTDOWN_INITIATED_BY_PEER.ErrorCode;
        if (!L->FirstClose) L->FirstClose = 2;
        break;
    case QUIC_CONNECTION_EVENT_CONNECTED: {
        L->Connected = 1; L->ConnectedMs = DiagElapsedMs(&L->Base.StartTime);
        QUIC_STATISTICS Stats;""", "callback CONNECTED")

    # callback : SHUTDOWN_COMPLETE
    s = sub(s, "    case QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE:\n        if (!Event->SHUTDOWN_COMPLETE.AppCloseInProgress) {\n            MsQuic->ConnectionClose(Connection);\n        }\n        sem_post(&L->Done);",
"""    case QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE:
        L->HsDone = Event->SHUTDOWN_COMPLETE.HandshakeCompleted ? 1 : 0;
        L->ShutdownMs = DiagElapsedMs(&L->Base.StartTime);
        if (!Event->SHUTDOWN_COMPLETE.AppCloseInProgress) {
            MsQuic->ConnectionClose(Connection);
        }
        sem_post(&L->Done);""", "callback SHUTDOWN_COMPLETE")

    # timeout flag
    s = sub(s, "                    /* delai depasse : fermeture SILENCIEUSE (pas de paquet), puis attente de l'evenement de fin */\n",
            "                    /* delai depasse : fermeture SILENCIEUSE (pas de paquet), puis attente de l'evenement de fin */\n                    L->TimedOut = 1;\n", "timeout")

    # record
    s = sub(s, "            R->Rx = L->Base.RxBytes;\n",
"""            R->Rx = L->Base.RxBytes;
            R->Connected = L->Connected; R->ConnectedMs = L->ConnectedMs;
            R->HasTransport = L->HasTransport; R->TStatus = L->TStatus; R->TErr = L->TErr;
            R->HasPeer = L->HasPeer; R->PErr = L->PErr; R->HsDone = L->HsDone;
            R->ShutdownMs = L->ShutdownMs; R->TimedOut = L->TimedOut; R->FirstClose = L->FirstClose;
""", "record")

    # print
    s = sub(s, "static int RunLoad(const char* Target, int Conc, double Seconds)\n{",
"""static void DiagPrintTail(FILE* Out, const LOAD_REC* R)
{
    const char* Cl = R->TimedOut ? "timeout" : (R->FirstClose == 1 ? "transport" : (R->FirstClose == 2 ? "peer" : "none"));
    fprintf(Out, " conn=%d conn_ms=", R->Connected);
    if (R->Connected) fprintf(Out, "%.3f", R->ConnectedMs); else fprintf(Out, "NA");
    fprintf(Out, " hs_done=%d close=%s tstatus=0x%x terr=0x%llx perr=0x%llx dur_ms=%.3f to=%d\\n",
            R->HsDone, Cl, R->TStatus, (unsigned long long)R->TErr, (unsigned long long)R->PErr, R->ShutdownMs, R->TimedOut);
}

static int RunLoad(const char* Target, int Conc, double Seconds)
{""", "RunLoad")
    s = sub(s, "                fprintf(Out, \"LOADCONN conc=%d worker=%d t_end=%lld ok=1 hs_ms=%.3f app_ms=%.3f rx=%llu\\n\",\n                        Conc, Ws[i].Id, R->TEndMs, R->HsMs, R->AppMs, R->Rx);",
            "                fprintf(Out, \"LOADCONN conc=%d worker=%d t_end=%lld ok=1 hs_ms=%.3f app_ms=%.3f rx=%llu\",\n                        Conc, Ws[i].Id, R->TEndMs, R->HsMs, R->AppMs, R->Rx);\n                DiagPrintTail(Out, R);", "print ok")
    s = sub(s, "                fprintf(Out, \"LOADCONN conc=%d worker=%d t_end=%lld ok=0 hs_ms=NaN app_ms=NaN rx=NA\\n\", Conc, Ws[i].Id, R->TEndMs);",
            "                fprintf(Out, \"LOADCONN conc=%d worker=%d t_end=%lld ok=0 hs_ms=NaN app_ms=NaN rx=NA\", Conc, Ws[i].Id, R->TEndMs);\n                DiagPrintTail(Out, R);", "print ko")
    return s


def patch_server(s):
    s = sub(s, "#include <signal.h>",
"""#include <signal.h>
#include <stdlib.h>
#include <time.h>
extern const QUIC_API_TABLE* MsQuic;
static volatile sig_atomic_t g_DumpPerf = 0;
static void DiagDumpHandler(int Sig) { (void)Sig; g_DumpPerf = 1; }
static void DiagDumpPerfCounters(void)
{
    uint64_t C[QUIC_PERF_COUNTER_MAX];
    uint32_t Len = sizeof(C);
    memset(C, 0, sizeof(C));
    const char* P = getenv("QUIC_PERF_DUMP");
    FILE* F = fopen(P ? P : "/tmp/quic_perf_counters.txt", "a");
    if (F == NULL) return;
    struct timespec T; clock_gettime(CLOCK_REALTIME, &T);
    if (QUIC_FAILED(MsQuic->GetParam(NULL, QUIC_PARAM_GLOBAL_PERF_COUNTERS, &Len, C))) {
        fprintf(F, "t=%lld GetParam(QUIC_PARAM_GLOBAL_PERF_COUNTERS) a echoue\\n", (long long)T.tv_sec * 1000LL + T.tv_nsec / 1000000LL);
        fclose(F); return;
    }
    fprintf(F, "t_ms=%lld CONN_CREATED=%llu CONN_HANDSHAKE_FAIL=%llu CONN_APP_REJECT=%llu CONN_RESUMED=%llu "
               "CONN_PROTOCOL_ERRORS=%llu CONN_NO_ALPN=%llu CONN_LOAD_REJECT=%llu PKTS_DROPPED=%llu "
               "PKTS_DECRYPTION_FAIL=%llu UDP_RECV=%llu UDP_SEND=%llu UDP_RECV_BYTES=%llu UDP_SEND_BYTES=%llu\\n",
        (long long)T.tv_sec * 1000LL + T.tv_nsec / 1000000LL,
        (unsigned long long)C[QUIC_PERF_COUNTER_CONN_CREATED], (unsigned long long)C[QUIC_PERF_COUNTER_CONN_HANDSHAKE_FAIL],
        (unsigned long long)C[QUIC_PERF_COUNTER_CONN_APP_REJECT], (unsigned long long)C[QUIC_PERF_COUNTER_CONN_RESUMED],
        (unsigned long long)C[QUIC_PERF_COUNTER_CONN_PROTOCOL_ERRORS], (unsigned long long)C[QUIC_PERF_COUNTER_CONN_NO_ALPN],
        (unsigned long long)C[QUIC_PERF_COUNTER_CONN_LOAD_REJECT], (unsigned long long)C[QUIC_PERF_COUNTER_PKTS_DROPPED],
        (unsigned long long)C[QUIC_PERF_COUNTER_PKTS_DECRYPTION_FAIL], (unsigned long long)C[QUIC_PERF_COUNTER_UDP_RECV],
        (unsigned long long)C[QUIC_PERF_COUNTER_UDP_SEND], (unsigned long long)C[QUIC_PERF_COUNTER_UDP_RECV_BYTES],
        (unsigned long long)C[QUIC_PERF_COUNTER_UDP_SEND_BYTES]);
    fclose(F);
}""", "include signal")
    s = sub(s, "    for (;;) {\n        pause();\n    }",
"""    signal(SIGUSR1, DiagDumpHandler);
    for (;;) {
        pause();
        if (g_DumpPerf) { g_DumpPerf = 0; DiagDumpPerfCounters(); }
    }""", "pause loop")
    return s


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    src, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    c = patch_client(open(os.path.join(src, "quics_load.c"), encoding="utf-8").read())
    open(os.path.join(out, "quics_load_diag.c"), "w", encoding="utf-8").write(c)
    s = patch_server(open(os.path.join(src, "s_server_quic.c"), encoding="utf-8").read())
    open(os.path.join(out, "s_server_quic_diag.c"), "w", encoding="utf-8").write(s)
    print("OK :", os.path.join(out, "quics_load_diag.c"), os.path.join(out, "s_server_quic_diag.c"))


if __name__ == "__main__":
    main()
