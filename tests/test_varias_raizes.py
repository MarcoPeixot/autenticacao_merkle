"""O modelo de várias raízes (``ref/varias_raizes.py``) e os ataques contra as variantes."""

import struct
import unittest

from ref import varias_raizes as vr
from tools import variantes_varias_raizes as va


class Matriz(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.padrao = va.matriz(False)
        cls.enderecos = va.matriz(True)

    def test_as_duas_compilacoes_decidem_igual(self):
        self.assertEqual(self.padrao, self.enderecos)

    def test_a_versao_completa_recusa_todos_os_ataques(self):
        self.assertEqual(va.aceitos(self.padrao, "completa"), [])

    def test_cada_variante_deixa_passar_so_os_ataques_da_regra_que_falta(self):
        revogada_como_nova = "Geração revogada declarada como nova"
        esperado = {
            "extensão mínima": ["Versão antiga", "Outro manifesto com a mesma versão", "Geração revogada",
                                revogada_como_nova],
            "sem R2": ["Manifesto com assinatura forjada", "Kernel de outro sistema"],
            "sem R3": ["Módulo alterado", "Prova de uma árvore com o manifesto de outra", revogada_como_nova],
            "sem R4": ["Permissão acima da autorizada"],
            "sem R5": ["Versão antiga", "Outro manifesto com a mesma versão"],
            "sem R6": ["Geração revogada"],
            "sem R7": [],
        }
        for variante, ataques in esperado.items():
            with self.subTest(variante=variante):
                self.assertEqual(va.aceitos(self.padrao, variante), ataques)

    def test_o_documento_esta_em_dia(self):
        self.assertEqual(va.SAIDA.read_text(encoding="utf-8"), va.documento(self.padrao),
                         "rode: python3 -m tools.variantes_varias_raizes --gravar")


class Modelo(unittest.TestCase):
    def test_profundidade_tem_pelo_menos_um_nivel(self):
        self.assertEqual([vr.profundidade(n) for n in (1, 2, 3, 4, 5, 8, 9)], [1, 1, 2, 2, 3, 3, 4])

    def test_linha_impressa(self):
        raiz = bytes(range(32))
        self.assertEqual(vr.Decisao(vr.ROLLBACK).linha(), "ROLLBACK - -")
        self.assertEqual(vr.Decisao(vr.OK, raiz, 7).linha(), f"OK {raiz.hex()} 7")
        self.assertEqual(vr.Decisao(vr.OK, None, 7).linha(tem_raiz=False), "OK - 7")

    def test_primeira_aceitacao_passa_o_estado_ao_formato_2(self):
        tabela = b"T" * 20
        antigo = vr.Registros(struct.pack(">IQ", 9, 1) + b"a" * 32, 1, vr.VERSAO_BYTES)
        estado = vr.montar_estado(tabela, antigo, vr.Aceita(7, 2, b"b" * 32, b"c" * 32))
        self.assertEqual(estado[:5], b"AMES\x02")
        registros = estado[vr.ESTADO_CABECALHO + len(tabela) + 4:]
        self.assertEqual(len(registros), 2 * vr.VERSAO_COM_COMPROVANTE_BYTES)
        # O registro antigo ganha um comprovante zerado e a árvore 7 entra antes da 9.
        self.assertEqual(registros[:76], struct.pack(">IQ", 7, 2) + b"b" * 32 + b"c" * 32)
        self.assertEqual(registros[76:], struct.pack(">IQ", 9, 1) + b"a" * 32 + bytes(32))

    def test_linha_de_base_nao_muda_a_largura_do_estado(self):
        tabela = b"T" * 20
        vazio = vr.Registros()
        estado = vr.montar_estado(tabela, vazio, vr.Aceita(9, 1, b"a" * 32, None))
        self.assertEqual(estado[4], 1)
        self.assertEqual(len(estado), vr.ESTADO_CABECALHO + len(tabela) + 4 + vr.VERSAO_BYTES)

    def test_estado_de_formato_desconhecido_e_recusado(self):
        self.assertIsNone(vr.ler_estado(b"AMES\x03" + bytes(8), 2420))

    def test_politica_com_autoridades_fora_de_ordem_e_recusada(self):
        chave = bytes(1312)
        def autoridade(numero):
            return struct.pack(">I", numero) + chave + struct.pack(">I", 1) + struct.pack(">IIQ", numero, 42, 1)
        cabecalho = b"AMPO\x01" + bytes([44]) + chave + struct.pack(">I", 2)
        self.assertIsNotNone(vr.ler_politica(cabecalho + autoridade(1) + autoridade(2), 1, 1, 42))
        self.assertIsNone(vr.ler_politica(cabecalho + autoridade(2) + autoridade(1), 1, 1, 42))
        self.assertIsNone(vr.ler_politica(cabecalho + autoridade(1) + autoridade(2) + b"x", 1, 1, 42))

    def test_duas_autoridades_na_mesma_arvore_deixam_a_arvore_ambigua(self):
        chave = bytes(1312)
        politica = b"AMPO\x01" + bytes([44]) + chave + struct.pack(">I", 2)
        for numero in (1, 2):
            politica += struct.pack(">I", numero) + chave + struct.pack(">I", 1) + struct.pack(">IIQ", 7, 42, 1)
        self.assertTrue(vr.ler_politica(politica, 7, 1, 42).arvore_ambigua)


if __name__ == "__main__":
    unittest.main()
