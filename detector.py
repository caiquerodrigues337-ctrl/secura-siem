from collections import Counter


def detectar_brute_force(eventos):

    contador = Counter()

    alertas = []

    for evento in eventos:

        if evento["tipo"] == "SSH_LOGIN_FAIL":
            contador[evento["ip"]] += 1

    for ip, tentativas in contador.items():

        if tentativas >= 3:

            alertas.append({
                "tipo": "BRUTE_FORCE",
                "ip": ip,
                "severidade": "alta",
                "descricao": "Possível brute force"
            })

    return alertas


def detectar_port_scan(eventos):

    contador = Counter()

    alertas = []

    for evento in eventos:

        if evento["tipo"] == "PORT_SCAN":
            contador[evento["ip"]] += 1

    for ip, quantidade in contador.items():

        if quantidade >= 2:

            alertas.append({
                "tipo": "PORT_SCAN",
                "ip": ip,
                "severidade": "critica",
                "descricao": "Possível port scan"
            })

    return alertas


def verificar_blacklist(eventos, blacklist):

    alertas = []

    for evento in eventos:

        if evento["ip"] in blacklist:

            alertas.append({
                "tipo": "BLACKLIST",
                "ip": evento["ip"],
                "severidade": "critica",
                "descricao": "IP blacklistado"
            })

    return alertas


def gerar_resumo_ameacas(alertas):

    print("\n===== RESUMO =====")

    for alerta in alertas:

        print(
            f"[{alerta['severidade'].upper()}] "
            f"{alerta['tipo']} -> "
            f"{alerta['ip']}"
        )