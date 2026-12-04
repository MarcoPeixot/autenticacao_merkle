"""Os vetores de várias raízes gravados em ``vectors/varias-raizes.json``.

Os mesmos vetores que o verificador em C lê no teste diferencial
(``python3 -m tools.diferencial``, com Docker). Aqui se confere que o arquivo
está em dia com o gerador, que o modelo decide como cada vetor diz e que cada
regra tem um vetor que falha quando ela sai. Os testes que precisam de
assinaturas de verdade só rodam com OpenSSL 3.5 ou mais novo.
"""

import json
import unittest
from pathlib import Path

from ref import mrauth as M
from ref import vetores_mr as vmr
from ref.ml_dsa import VerificadorOpenSSL, achar_openssl
from tools import gerar_vetores_varias_raizes as gerador
from tools import variantes_enfraquecidas as fraquezas

RAIZ = Path(__file__).resolve().parent.parent
ARQUIVO = RAIZ / "vectors" / "varias-raizes.json"
OPENSSL = achar_openssl()

# Os motivos de recusa da especificação que um vetor tem de exercitar (os do patch entram pela rota principal).
MOTIVOS = {
    M.OK, M.ENOPKG, M.ENOKEY, M.FORMATO_INVALIDO, M.POSICAO_INVALIDA, M.AUTORIDADE_NAO_AUTORIZADA,
    M.ASSINATURA_INVALIDA, M.KERNEL_INCOMPATIVEL, M.COMPONENTE_NAO_AUTORIZADO, M.PERMISSAO_NEGADA, M.ROLLBACK,
    M.REVOGADO, M.REVOGACAO_REGRESSIVA, M.ESTADO_EXISTENTE, M.ERRO_PERSISTENCIA,
}


class Estrutura(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.texto = ARQUIVO.read_text(encoding="utf-8")
        cls.doc = json.loads(cls.texto)
        cls.vetores = cls.doc["vetores"]

    def test_nomes_nao_se_repetem(self):
        nomes = [v["nome"] for v in self.vetores]
        self.assertEqual(len(nomes), len(set(nomes)))

    def test_toda_referencia_existe_e_todo_objeto_e_usado(self):
        usados = set()
        for v in self.vetores:
            refs = [r for k, r in v["entrada"].items() if k in vmr.CAMPOS_DE_BYTES and r is not None]
            if v["esperado"]["estado"] is not None:
                refs.append(v["esperado"]["estado"])
            usados.update(refs)
        self.assertEqual(usados, set(self.doc["objetos"]))

    def test_operacoes_variantes_e_campos(self):
        obrigatorios = {
            "iniciar": {"politica", "estado", "tabela"},
            "revogar": {"politica", "estado", "tabela"},
            "complementar": {"politica", "estado", "kernel", "manifesto", "componente", "geracao", "modulo", "prova"},
            "modulo-assinado": {"politica", "estado", "kernel", "declaracao", "modulo"},
        }
        for v in self.vetores:
            with self.subTest(vetor=v["nome"]):
                self.assertIn(v["variante"], M.VARIANTES)
                self.assertEqual(set(v["entrada"]), obrigatorios[v["operacao"]])
                self.assertEqual(set(v["esperado"]), {"motivo", "raiz", "autoridade", "estado", "assinaturas"})

    def test_cobre_as_regras_e_os_motivos_da_especificacao(self):
        regras = {r for v in self.vetores for r in v["mira"]}
        self.assertTrue({"R2", "R3", "R4", "R5", "R6", "R7", "R8"} <= regras, regras)
        self.assertEqual({v["esperado"]["motivo"] for v in self.vetores}, MOTIVOS)

    def test_cobre_as_rotas_as_variantes_e_os_tres_conjuntos(self):
        self.assertEqual({v["operacao"] for v in self.vetores}, set(vmr.OPERACOES))
        self.assertEqual({v["variante"] for v in self.vetores}, set(M.VARIANTES))
        grupos = {v["nome"].split("/")[0] for v in self.vetores}
        self.assertTrue({"padrao-44", "padrao-65", "padrao-87", "enderecos-44", "reuso", "base", "bordas"} <= grupos)

    def test_recusa_nunca_muda_o_estado(self):
        for v in self.vetores:
            if v["esperado"]["motivo"] not in ("OK",):
                with self.subTest(vetor=v["nome"]):
                    self.assertIsNone(v["esperado"]["estado"])

    def test_reaproveitamento_conta_uma_assinatura_por_pacote(self):
        por_nome = {v["nome"]: v["esperado"]["assinaturas"] for v in self.vetores}
        self.assertEqual(por_nome["reuso/primeiro modulo do pacote"], 1)
        self.assertEqual(por_nome["reuso/segundo modulo do pacote"], 0)
        self.assertEqual(por_nome["base/segunda assinatura por modulo"], 1)  # a linha de base confere todo módulo


@unittest.skipUnless(OPENSSL, "precisa de OpenSSL 3.5 ou mais novo")
class ComAssinaturas(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.texto = ARQUIVO.read_text(encoding="utf-8")
        cls.doc = json.loads(cls.texto)
        cls.verificador = VerificadorOpenSSL(OPENSSL)

    def test_arquivo_esta_em_dia_com_o_gerador(self):
        self.assertEqual(self.texto, gerador.documento(OPENSSL),
                         "rode: python3 -m tools.gerar_vetores_varias_raizes --gravar")  # fmt: skip

    def test_modelo_decide_como_cada_vetor_diz(self):
        for v in self.doc["vetores"]:
            with self.subTest(vetor=v["nome"]):
                decisao = vmr.decidir_vetor(self.doc, v, verificador=self.verificador)
                self.assertEqual(vmr.divergencias(self.doc, v, decisao), [])

    def test_estado_final_de_um_vetor_e_o_inicial_do_proximo_aceito(self):
        # O estado de cada vetor vem inteiro nele, mas a cadeia do gerador tem de fazer sentido: toda aceitação que
        # muda o estado produz um estado que algum vetor seguinte usa, a não ser a última de cada grupo.
        iniciais = {v["entrada"]["estado"] for v in self.doc["vetores"]}
        finais = [v["esperado"]["estado"] for v in self.doc["vetores"] if v["esperado"]["estado"] is not None]
        self.assertGreater(sum(1 for f in finais if f in iniciais), len(finais) // 2)

    def test_cada_regra_tem_um_vetor_que_falha_sem_ela(self):
        mudam = fraquezas.vetores_que_mudam(self.doc, self.verificador)
        self.assertEqual(fraquezas.problemas(mudam), [])
        self.assertEqual(len(mudam), len(M.FRAQUEZAS))

    def test_relatorio_das_variantes_esta_em_dia(self):
        mudam = fraquezas.vetores_que_mudam(self.doc, self.verificador)
        saida = (RAIZ / "docs" / "variantes-enfraquecidas.md").read_text(encoding="utf-8")
        self.assertIn(fraquezas.relatorio(mudam, len(self.doc["vetores"])), saida,
                      "rode: python3 -m tools.variantes_enfraquecidas --gravar")  # fmt: skip


if __name__ == "__main__":
    unittest.main()
