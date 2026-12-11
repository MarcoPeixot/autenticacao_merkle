"""Roda os vetores de várias raízes no verificador em C e no modelo em Python.

Cada passo de ``vectors/varias-raizes.json`` vira uma chamada ao executável,
com os arquivos gravados numa pasta temporária. A linha impressa, o código de
saída e o SHA-256 do arquivo de estado têm de ser os do vetor, e o modelo tem
de dar o mesmo. Com o executável instrumentado (``verificar-contagem``), também
confere quantas assinaturas ML-DSA cada passo verifica.

Uso (pelo ``make -C verifier test``, que já passa os três executáveis):

    python3 -m tools.comparar_varias_raizes verificar verificar-enderecos [verificar-contagem]
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

from tools.gerar_vetores_varias_raizes import SAIDA, executar_passo

ARGUMENTOS = {
    "iniciar": ("politica", "@estado", "tabela", "agora"),
    "revogar": ("politica", "@estado", "tabela", "agora"),
    "registrar": ("politica", "@estado", "kernel", "manifesto", "agora"),
    "complementar": ("politica", "@estado", "kernel", "manifesto", "componente", "geracao",
                     "modulo", "prova", "agora", "contexto"),
    "modulo-assinado": ("politica", "@estado", "kernel", "declaracao", "modulo", "agora", "contexto"),
}
ARQUIVOS = {"politica", "tabela", "manifesto", "modulo", "prova", "declaracao"}


def resumo_do_arquivo(caminho: Path) -> Optional[str]:
    return hashlib.sha256(caminho.read_bytes()).hexdigest() if caminho.exists() else None


def argumentos(passo: Dict, blobs: Dict[str, str], pasta: Path) -> List[str]:
    saida = [passo["comando"]]
    for campo in ARGUMENTOS[passo["comando"]]:
        if campo == "@estado":
            saida.append(str(pasta / "estado"))
        elif campo in ARQUIVOS:
            # O módulo vai com o nome de arquivo do vetor: o verificador confere esse nome.
            caminho = pasta / (passo["arquivo"] if campo == "modulo" else campo)
            caminho.write_bytes(bytes.fromhex(blobs[passo[campo]]))
            saida.append(str(caminho))
        else:
            saida.append(str(passo[campo]))
    return saida


def rodar(cenario: Dict, blobs: Dict[str, str], validas: set, executavel: str, contar: bool) -> List[str]:
    """Os problemas de um cenário num executável; lista vazia se tudo bate."""
    problemas = []
    estado: Optional[bytes] = None
    with tempfile.TemporaryDirectory() as nome:
        pasta = Path(nome)
        for passo in cenario["passos"]:
            onde = f"{cenario['nome']}, {passo['nome']} ({Path(executavel).name})"
            execucao = subprocess.run([executavel, *argumentos(passo, blobs, pasta)], capture_output=True, text=True)
            linha = execucao.stdout.strip()
            linha_modelo, estado, conferencias = executar_passo(passo, blobs, estado, validas, cenario["formato"])
            arquivo = resumo_do_arquivo(pasta / "estado")
            modelo = hashlib.sha256(estado).hexdigest() if estado is not None else None
            if linha != passo["esperado"] or linha_modelo != passo["esperado"]:
                def motivo(texto: str) -> str:
                    return texto.split()[0] if texto.split() else "nada"
                problemas.append(f"{onde}: C={motivo(linha)}, Python={motivo(linha_modelo)}, "
                                 f"esperado={motivo(passo['esperado'])}")
                problemas.append(f"  C: {linha!r}\n  Python: {linha_modelo!r}\n  esperado: {passo['esperado']!r}")
            if execucao.returncode != (0 if passo["esperado"].startswith("OK ") else 1):
                problemas.append(f"{onde}: código de saída {execucao.returncode}")
            if arquivo != passo["estado"] or modelo != passo["estado"]:
                problemas.append(f"{onde}: estado do C {arquivo}, do Python {modelo}, esperado {passo['estado']}")
            erros = execucao.stderr.splitlines()
            if contar:
                if erros != ["ML-DSA"] * passo["ml_dsa"] or conferencias != passo["ml_dsa"]:
                    problemas.append(f"{onde}: {len(erros)} conferências ML-DSA no C, {conferencias} no Python, "
                                     f"esperado {passo['ml_dsa']}")
            elif erros:
                problemas.append(f"{onde}: saída de erro {execucao.stderr!r}")
            if problemas:
                break
    return problemas


def main(argv: List[str]) -> int:
    if len(argv) not in (2, 3):
        print(__doc__)
        return 2
    padrao, enderecos = argv[0], argv[1]
    contagem = argv[2] if len(argv) == 3 else None
    dados = json.loads(SAIDA.read_text(encoding="utf-8"))
    blobs, validas = dados["blobs"], set(dados["assinaturas_validas"])

    problemas, passos = [], 0
    for cenario in dados["cenarios"]:
        executavel = padrao if cenario["formato"] == 1 else enderecos
        problemas += rodar(cenario, blobs, validas, executavel, False)
        if contagem and cenario["formato"] == 1:
            problemas += rodar(cenario, blobs, validas, contagem, True)
        passos += len(cenario["passos"])

    if problemas:
        print("\n".join(problemas))
        return 1
    print(f"{passos} passos de {len(dados['cenarios'])} cenários com a mesma linha, o mesmo estado "
          f"e as mesmas conferências ML-DSA no C e no Python.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
