"""Verificação de assinaturas ML-DSA (FIPS 204) para o modelo de várias raízes.

A biblioteca padrão do Python não tem ML-DSA, então a verificação chama o
``openssl`` 3.5 ou mais novo, o mesmo que o verificador em C usa por dentro. O
modelo só depende da interface de ``VerificadorMLDSA``: os testes que não
precisam de assinaturas de verdade podem passar um verificador de mentira.

A chave pública do verificador em C é a chave bruta do FIPS 204. O ``openssl``
lê o formato DER (SubjectPublicKeyInfo), então a chave bruta é embrulhada aqui.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, Optional, Protocol, Tuple

# Conjunto -> (bytes da chave pública bruta, bytes da assinatura), FIPS 204.
TAMANHOS: Dict[int, Tuple[int, int]] = {44: (1312, 2420), 65: (1952, 3309), 87: (2592, 4627)}

# id-ml-dsa-44, 65 e 87 são 2.16.840.1.101.3.4.3.17, .18 e .19.
_ULTIMO_ARCO_DO_OID = {44: 17, 65: 18, 87: 19}
_PREFIXO_DO_OID = bytes.fromhex("6086480165030403")  # 2.16.840.1.101.3.4.3, sem o último arco


class ErroCriptografico(Exception):
    """A verificação não pôde ser feita (não é o mesmo que a assinatura ser inválida)."""


class VerificadorMLDSA(Protocol):
    def verificar(self, conjunto: int, publica: bytes, mensagem: bytes, assinatura: bytes) -> bool:
        """True se a assinatura vale, False se não vale. Levanta ``ErroCriptografico`` se não deu para verificar."""


def _comprimento_der(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    corpo = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(corpo)]) + corpo


def _tlv(etiqueta: int, corpo: bytes) -> bytes:
    return bytes([etiqueta]) + _comprimento_der(len(corpo)) + corpo


def chave_publica_em_der(conjunto: int, bruta: bytes) -> bytes:
    """SubjectPublicKeyInfo de uma chave pública ML-DSA bruta."""
    oid = _tlv(0x06, _PREFIXO_DO_OID + bytes([_ULTIMO_ARCO_DO_OID[conjunto]]))
    algoritmo = _tlv(0x30, oid)
    return _tlv(0x30, algoritmo + _tlv(0x03, b"\x00" + bruta))


def versao_do_openssl(executavel: str) -> Optional[Tuple[int, int]]:
    """(maior, menor) de um OpenSSL, ou None se não for OpenSSL (o LibreSSL do macOS, por exemplo)."""
    try:
        texto = subprocess.run([executavel, "version"], capture_output=True, text=True).stdout
    except OSError:
        return None
    achado = re.match(r"OpenSSL (\d+)\.(\d+)", texto)
    return (int(achado.group(1)), int(achado.group(2))) if achado else None


def achar_openssl() -> Optional[str]:
    """Um ``openssl`` 3.5 ou mais novo, que é quando o ML-DSA entrou: variável OPENSSL, PATH ou Homebrew."""
    candidatos = [
        os.environ.get("OPENSSL"),
        shutil.which("openssl"),
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
    ]
    for candidato in candidatos:
        if candidato and (versao_do_openssl(candidato) or (0, 0)) >= (3, 5):
            return candidato
    return None


class VerificadorOpenSSL:
    """Verifica com ``openssl pkeyutl -verify``. Guarda as respostas, que são sempre as mesmas para a mesma entrada."""

    def __init__(self, executavel: Optional[str] = None):
        self.executavel = executavel or achar_openssl()
        if self.executavel is None:
            raise ErroCriptografico("precisa de OpenSSL 3.5 ou mais novo (variável OPENSSL, PATH ou Homebrew)")
        self._respostas: Dict[Tuple[int, bytes, bytes, bytes], bool] = {}

    def verificar(self, conjunto: int, publica: bytes, mensagem: bytes, assinatura: bytes) -> bool:
        chave = (conjunto, publica, mensagem, assinatura)
        if chave not in self._respostas:
            self._respostas[chave] = self._perguntar(conjunto, publica, mensagem, assinatura)
        return self._respostas[chave]

    def _perguntar(self, conjunto: int, publica: bytes, mensagem: bytes, assinatura: bytes) -> bool:
        with tempfile.TemporaryDirectory() as pasta:
            raiz = Path(pasta)
            (raiz / "chave.der").write_bytes(chave_publica_em_der(conjunto, publica))
            (raiz / "mensagem").write_bytes(mensagem)
            (raiz / "assinatura").write_bytes(assinatura)
            execucao = subprocess.run(
                [self.executavel, "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER",
                 "-inkey", str(raiz / "chave.der"), "-in", str(raiz / "mensagem"),
                 "-sigfile", str(raiz / "assinatura")],
                capture_output=True, text=True,
            )  # fmt: skip
        if execucao.returncode == 0:
            return True
        if "Signature Verification Failure" in execucao.stdout + execucao.stderr:
            return False
        raise ErroCriptografico(f"openssl não verificou: {execucao.stdout}{execucao.stderr}".strip())
