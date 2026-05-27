import ipaddress
import requests

from requests.exceptions import (
    Timeout,
    ConnectionError,
    HTTPError,
    RequestException
)

IPINFO_URL = "https://ipinfo.io/{ip}/json"


def eh_ip_privado(ip):

    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def validar_ip(ip):

    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def consultar_ip(ip, cache):

    if ip in cache:
        return cache[ip]

    if not validar_ip(ip):

        return {
            "ip": ip,
            "erro": "IP inválido"
        }

    if eh_ip_privado(ip):

        resultado = {
            "ip": ip,
            "privado": True,
            "pais": "Rede Privada",
            "cidade": "-",
            "org": "-",
            "hostname": "-"
        }

        cache[ip] = resultado

        return resultado

    try:

        response = requests.get(
            IPINFO_URL.format(ip=ip),
            timeout=5
        )

        if response.status_code == 429:

            return {
                "ip": ip,
                "erro": "Limite de requisições excedido"
            }

        response.raise_for_status()

        dados = response.json()

        resultado = {
            "ip": ip,
            "privado": False,
            "pais": dados.get("country"),
            "cidade": dados.get("city"),
            "org": dados.get("org"),
            "hostname": dados.get("hostname")
        }

        cache[ip] = resultado

        return resultado

    except Timeout:

        return {
            "ip": ip,
            "erro": "Timeout"
        }

    except ConnectionError:

        return {
            "ip": ip,
            "erro": "Erro de conexão"
        }

    except HTTPError as erro:

        return {
            "ip": ip,
            "erro": str(erro)
        }

    except RequestException as erro:

        return {
            "ip": ip,
            "erro": str(erro)
        }


def enriquecer_alertas(alertas, cache):

    alertas_enriquecidos = []

    for alerta in alertas:

        ip = alerta.get("ip")

        if not ip:
            continue

        dados_ip = consultar_ip(ip, cache)

        alerta_enriquecido = {
            **alerta,
            "enriquecimento": dados_ip
        }

        alertas_enriquecidos.append(alerta_enriquecido)

    return alertas_enriquecidos


def exibir_enriquecimento(dados_ip):

    print("\n===== ENRIQUECIMENTO =====")

    for chave, valor in dados_ip.items():

        print(f"{chave}: {valor}")

    print("==========================")