import json


def carregar_regras(caminho):

    with open(caminho, "r", encoding="utf-8") as arquivo:
        return json.load(arquivo)


def aplicar_regras(eventos, regras):

    alertas = []

    for evento in eventos:

        for regra in regras:

            if evento["tipo"] == regra["tipo"]:

                alertas.append({
                    **evento,
                    "descricao": regra["descricao"],
                    "severidade": regra["severidade"]
                })

    return alertas