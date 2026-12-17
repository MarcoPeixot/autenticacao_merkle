"""Os vetores de várias raízes (``vectors/varias-raizes.json``) no modelo em Python.

O C roda os mesmos vetores em ``tools/comparar_varias_raizes.py``, pelo
``make -C verifier test``. Aqui não precisa de Docker: o modelo reproduz cada
passo, e o arquivo é conferido contra o gerador quando há um OpenSSL 3.5.
"""

import hashlib
import json
import unittest
from collections import Counter

from ref import varias_raizes as vr
from tools.conjuntos import achar_openssl
from tools.gerar_vetores_varias_raizes import SAIDA, documento, executar_passo


class VetoresVariasRaizes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.texto = SAIDA.read_text(encoding="utf-8")
        cls.dados = json.loads(cls.texto)
        cls.blobs = cls.dados["blobs"]
        cls.validas = set(cls.dados["assinaturas_validas"])

    def reproduzir(self, cenario):
        """(passo, linha, estado, conferências) de cada passo, no modelo."""
        estado, saida = None, []
        for passo in cenario["passos"]:
            linha, estado, conferencias = executar_passo(passo, self.blobs, estado, self.validas, cenario["formato"])
            saida.append((passo, linha, estado, conferencias))
        return saida

    def test_arquivo_esta_em_dia_com_o_gerador(self):
        executavel = achar_openssl()
        if executavel is None:
            self.skipTest("sem OpenSSL 3.5 ou mais novo")
        self.assertEqual(self.texto, documento(executavel), "rode: python3 -m tools.gerar_vetores_varias_raizes --gravar")

    def test_modelo_reproduz_cada_passo(self):
        for cenario in self.dados["cenarios"]:
            for passo, linha, estado, conferencias in self.reproduzir(cenario):
                with self.subTest(cenario=cenario["nome"], passo=passo["nome"]):
                    self.assertEqual(linha, passo["esperado"])
                    self.assertEqual(hashlib.sha256(estado).hexdigest() if estado else None, passo["estado"])
                    self.assertEqual(conferencias, passo["ml_dsa"])

    def test_cobre_os_motivos_que_nao_dependem_do_sistema_de_arquivos(self):
        motivos = Counter(p["esperado"].split()[0] for c in self.dados["cenarios"] for p in c["passos"])
        esperados = {
            vr.OK, vr.ENOPKG, vr.ENOKEY, vr.FORMATO_INVALIDO, vr.POSICAO_INVALIDA, vr.AUTORIDADE_NAO_AUTORIZADA,
            vr.ASSINATURA_INVALIDA, vr.KERNEL_INCOMPATIVEL, vr.RELOGIO_REGRESSIVO, vr.REVOGACAO_EXPIRADA,
            vr.MANIFESTO_EXPIRADO, vr.VALIDADE_EXCESSIVA, vr.COMPONENTE_NAO_AUTORIZADO, vr.NOME_MODULO_NAO_AUTORIZADO,
            vr.ALIAS_NAO_AUTORIZADO, vr.PERMISSAO_NEGADA, vr.ROLLBACK, vr.REVOGADO, vr.REVOGACAO_REGRESSIVA, vr.ESTADO_EXISTENTE,
        }
        self.assertEqual(set(motivos), esperados)

    def test_os_tres_conjuntos_e_os_dois_formatos(self):
        self.assertEqual({c["conjunto"] for c in self.dados["cenarios"]}, {44, 65, 87})
        self.assertEqual({c["formato"] for c in self.dados["cenarios"]}, {1, 2})

    def test_nomes_nao_se_repetem_num_cenario(self):
        for cenario in self.dados["cenarios"]:
            nomes = [p["nome"] for p in cenario["passos"]]
            self.assertEqual(len(nomes), len(set(nomes)), cenario["nome"])

    def test_registrar_e_comprovante_evitam_nova_conferencia_ml_dsa(self):
        cenario = self.dados["cenarios"][0]
        passos = {passo["nome"]: (estado, conferencias) for passo, _, estado, conferencias in self.reproduzir(cenario)}
        self.assertEqual(passos["tabela inicial"][0][4], 3)
        self.assertEqual(passos["registrar manifesto v2 na instalação"][1], 1)
        self.assertEqual(passos["primeiro módulo após registrar reaproveita comprovante"][1], 0)
        self.assertEqual(passos["segundo módulo reaproveita comprovante"][1], 0)
        self.assertEqual(passos["chave trocada na política"][1], 1)


if __name__ == "__main__":
    unittest.main()
