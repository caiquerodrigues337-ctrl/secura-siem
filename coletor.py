import os


def carregar_todos_os_logs(pasta_logs):

    eventos = []

    for arquivo in os.listdir(pasta_logs):

        caminho = os.path.join(pasta_logs, arquivo)

        with open(caminho, "r", encoding="utf-8") as f:

            for linha in f:

                partes = linha.strip().split()

                if len(partes) < 4:
                    continue

                timestamp = f"{partes[0]} {partes[1]}"
                tipo = partes[2]
                ip = partes[3]

                eventos.append({
                    "timestamp": timestamp,
                    "tipo": tipo,
                    "ip": ip,
                    "fonte": arquivo
                })

    return eventos