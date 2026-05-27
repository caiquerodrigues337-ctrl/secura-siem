from coletor import carregar_todos_os_logs
from regras import carregar_regras, aplicar_regras

from detector import (
    detectar_brute_force,
    detectar_port_scan,
    verificar_blacklist,
    gerar_resumo_ameacas
)

from enriquecimento import enriquecer_alertas

from relatorios import (
    exibir_menu,
    resumo_geral,
    filtrar_eventos,
    buscar_ip,
    top_ips,
    exportar_relatorio_json,
    exibir_tabela
)

PASTA_LOGS = "logs"

ARQUIVO_REGRAS = "config/regras.json"

BLACKLIST = {
    "185.220.101.1",
    "45.33.32.156",
    "91.240.118.172",
    "23.94.5.100"
}


def inicializar_siem():

    eventos = carregar_todos_os_logs(PASTA_LOGS)

    regras = carregar_regras(ARQUIVO_REGRAS)

    alertas = aplicar_regras(eventos, regras)

    alertas.extend(detectar_brute_force(eventos))
    alertas.extend(detectar_port_scan(eventos))
    alertas.extend(verificar_blacklist(eventos, BLACKLIST))

    cache_enriquecimento = {}

    alertas_enriquecidos = enriquecer_alertas(
        alertas,
        cache_enriquecimento
    )

    return eventos, alertas_enriquecidos, cache_enriquecimento


def executar_dashboard(eventos, alertas, cache):

    while True:

        exibir_menu()

        opcao = input("Escolha uma opção: ")

        if opcao == "1":

            resumo_geral(eventos, alertas)

        elif opcao == "2":

            ip = input("Digite o IP: ")

            buscar_ip(ip, eventos, alertas, cache)

        elif opcao == "3":

            top_ips(eventos)

        elif opcao == "4":

            fonte = input("Fonte: ") or None
            tipo = input("Tipo: ") or None
            ip = input("IP: ") or None

            resultado = filtrar_eventos(
                eventos,
                fonte=fonte,
                tipo=tipo,
                ip=ip
            )

            exibir_tabela(
                resultado,
                ["timestamp", "fonte", "tipo", "ip"]
            )

        elif opcao == "5":

            exportar_relatorio_json(
                {
                    "eventos": eventos,
                    "alertas": alertas
                },
                "saida/relatorio_siem.json"
            )

        elif opcao == "0":

            print("Encerrando...")
            break

        else:
            print("Opção inválida")


def main():

    eventos, alertas, cache = inicializar_siem()

    gerar_resumo_ameacas(alertas)

    executar_dashboard(eventos, alertas, cache)


if __name__ == "__main__":
    main()