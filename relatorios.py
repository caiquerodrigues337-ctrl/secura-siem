import json
import os

from collections import Counter
from datetime import datetime


def exibir_menu():

    print("""
================================================
              SECURAPY SIEM
================================================

[1] Resumo Geral
[2] Buscar IP
[3] Top IPs
[4] Filtrar Eventos
[5] Exportar Relatório
[0] Sair

================================================
""")


def resumo_geral(eventos, alertas):

    total_eventos = len(eventos)
    total_alertas = len(alertas)

    severidades = Counter(
        alerta.get("severidade", "desconhecida")
        for alerta in alertas
    )

    fontes = Counter(
        evento.get("fonte", "desconhecida")
        for evento in eventos
    )

    print("\n===== RESUMO GERAL =====")

    print(f"Eventos : {total_eventos}")
    print(f"Alertas : {total_alertas}")

    print("\n--- Severidades ---")

    for severidade, quantidade in severidades.items():

        print(f"{severidade}: {quantidade}")

    print("\n--- Fontes ---")

    for fonte, quantidade in fontes.items():

        print(f"{fonte}: {quantidade}")

    print("========================")


def filtrar_eventos(
    eventos,
    fonte=None,
    tipo=None,
    ip=None
):

    return [
        evento for evento in eventos
        if (
            (fonte is None or evento.get("fonte") == fonte)
            and
            (tipo is None or evento.get("tipo") == tipo)
            and
            (ip is None or evento.get("ip") == ip)
        )
    ]


def buscar_ip(
    ip,
    eventos,
    alertas,
    cache_enriquecimento
):

    eventos_ip = [
        evento for evento in eventos
        if evento.get("ip") == ip
    ]

    alertas_ip = [
        alerta for alerta in alertas
        if alerta.get("ip") == ip
    ]

    enriquecimento = cache_enriquecimento.get(ip)

    print("\n===== BUSCA IP =====")

    print(f"IP: {ip}")

    print(f"Eventos: {len(eventos_ip)}")
    print(f"Alertas: {len(alertas_ip)}")

    if enriquecimento:

        print("\n--- Enriquecimento ---")

        for chave, valor in enriquecimento.items():

            print(f"{chave}: {valor}")

    print("=====================")


def top_ips(eventos, n=10):

    ips = [
        evento.get("ip")
        for evento in eventos
        if evento.get("ip")
    ]

    ranking = Counter(ips).most_common(n)

    print("\n===== TOP IPS =====")

    for posicao, (ip, quantidade) in enumerate(ranking, start=1):

        print(
            f"{posicao:02} - "
            f"{ip:<20} "
            f"{quantidade} eventos"
        )

    print("===================")


def exportar_relatorio_json(dados, caminho):

    os.makedirs(
        os.path.dirname(caminho),
        exist_ok=True
    )

    relatorio = {
        "gerado_em": datetime.now().isoformat(),
        "dados": dados
    }

    with open(caminho, "w", encoding="utf-8") as arquivo:

        json.dump(
            relatorio,
            arquivo,
            indent=4,
            ensure_ascii=False
        )

    print(f"\nRelatório exportado: {caminho}")


def exibir_tabela(dados, colunas):

    if not dados:

        print("Nenhum dado encontrado")
        return

    largura = 20

    cabecalho = "".join(
        coluna.upper().ljust(largura)
        for coluna in colunas
    )

    print("\n" + cabecalho)

    print("-" * len(cabecalho))

    for item in dados:

        linha = "".join(
            str(item.get(coluna, "-")).ljust(largura)
            for coluna in colunas
        )

        print(linha)