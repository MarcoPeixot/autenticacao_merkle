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
            "extensão mínima": [
                "Versão antiga",
                "Outro manifesto com a mesma versão",
                "Congelamento: manifesto expirado",
                "Congelamento: tabela de revogação expirada",
                "Retrocesso do relógio",
                "Geração revogada",
                revogada_como_nova,
                "Autoridade NVIDIA publica módulo ext4",
                "Módulo autorizado no arquivo ext4.ko",
                "Alias com o nome de um módulo do kernel",
                "Alias de hardware de outro fabricante",
            ],
            "sem R2": ["Manifesto com assinatura forjada", "Kernel de outro sistema"],
            "sem R3": [
                "Versão antiga",
                "Outro manifesto com a mesma versão",
                "Congelamento: manifesto expirado",
                "Congelamento: tabela de revogação expirada",
                "Retrocesso do relógio",
            ],
            "sem R4": [],
            "sem R5": [
                "Módulo alterado",
                "Prova de uma árvore com o manifesto de outra",
                revogada_como_nova,
            ],
            "sem R6": ["Geração revogada"],
            "sem R7": [
                "Permissão acima da autorizada",
                "Carga em lockdown sem permissão",
                "Autoridade NVIDIA publica módulo ext4",
                "Módulo autorizado no arquivo ext4.ko",
                "Alias com o nome de um módulo do kernel",
                "Alias de hardware de outro fabricante",
            ],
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

    def test_montar_estado_ames_v3_ordena_arvores_e_guarda_ultimo_tempo(self):
        tabela = b"T" * 20
        antigo = vr.Registros(struct.pack(">IQ", 9, 1) + b"a" * 32 + bytes(32), 1, vr.VERSAO_BYTES)
        estado = vr.montar_estado(12345, tabela, antigo, vr.Aceita(7, 2, b"b" * 32, b"c" * 32))
        self.assertEqual(estado[:5], b"AMES\x03")
        self.assertEqual(struct.unpack_from(">QI", estado, 5), (12345, len(tabela)))
        registros = estado[vr.ESTADO_CABECALHO + len(tabela) + 4:]
        self.assertEqual(len(registros), 2 * vr.VERSAO_BYTES)
        self.assertEqual(registros[:76], struct.pack(">IQ", 7, 2) + b"b" * 32 + b"c" * 32)
        self.assertEqual(registros[76:], struct.pack(">IQ", 9, 1) + b"a" * 32 + bytes(32))

    def test_estado_de_formato_antigo_ou_desconhecido_e_recusado(self):
        # Um estado válido, em que só o byte de formato muda: a recusa vem do formato, e não de outro campo.
        tabela = struct.pack(">4sBQQI", b"AMRV", 1, 1, 10, 0) + bytes(2420)
        valido = vr.montar_estado(5, tabela, vr.Registros(), None)
        self.assertIsNotNone(vr.ler_estado(valido, 2420))
        for versao in (1, 2, 4):
            self.assertIsNone(vr.ler_estado(valido[:4] + bytes([versao]) + valido[5:], 2420))

    def test_politica_ampo_v3_valida_ordem_nomes_e_padroes(self):
        chave = bytes(1312)
        nomes = vr.codificar_lista_nomes(["nvidia"])
        principais = vr.codificar_lista_nomes(["ext4"])
        padroes = vr.codificar_lista_padroes(["pci:v000010DE*"])

        def autoridade(numero):
            return (struct.pack(">I", numero) + chave + struct.pack(">I", 1) + struct.pack(">IIQ", numero, 42, 1)
                    + nomes + padroes)

        cabecalho = b"AMPO\x03" + bytes([44]) + chave + struct.pack(">Q", vr.VALIDADE_MAXIMA_PADRAO) + principais + struct.pack(">I", 2)
        pol = vr.ler_politica(cabecalho + autoridade(1) + autoridade(2), 1, 1, 42)
        self.assertIsNotNone(pol)
        self.assertEqual(pol.nomes_principais, frozenset({"ext4"}))
        self.assertEqual(pol.nomes_autorizados, frozenset({"nvidia"}))
        self.assertEqual(pol.padroes_alias, (b"pci:v000010DE*",))
        self.assertIsNone(vr.ler_politica(cabecalho + autoridade(2) + autoridade(1), 1, 1, 42))
        self.assertIsNone(vr.ler_politica(cabecalho + autoridade(1) + autoridade(2) + b"x", 1, 1, 42))

    def test_duas_autoridades_na_mesma_arvore_deixam_a_arvore_ambigua(self):
        chave = bytes(1312)
        nomes = vr.codificar_lista_nomes(["nvidia"])
        politica = b"AMPO\x03" + bytes([44]) + chave + struct.pack(">Q", vr.VALIDADE_MAXIMA_PADRAO) + struct.pack(">I", 0) + struct.pack(">I", 2)
        for numero in (1, 2):
            politica += struct.pack(">I", numero) + chave + struct.pack(">I", 1) + struct.pack(">IIQ", 7, 42, 1) + nomes + struct.pack(">I", 0)
        self.assertTrue(vr.ler_politica(politica, 7, 1, 42).arvore_ambigua)

    def test_padroes_de_alias_invalidos_derrubam_a_politica(self):
        chave = bytes(1312)

        def politica(padroes_brutos):
            corpo = (b"AMPO\x03" + bytes([44]) + chave + struct.pack(">Q", vr.VALIDADE_MAXIMA_PADRAO)
                     + struct.pack(">I", 0) + struct.pack(">I", 1) + struct.pack(">I", 1) + chave + struct.pack(">I", 1)
                     + struct.pack(">IIQ", 7, 42, 1) + vr.codificar_lista_nomes(["nvidia"]))
            return corpo + padroes_brutos

        def lista(*padroes):
            return struct.pack(">I", len(padroes)) + b"".join(bytes([len(p)]) + p for p in padroes)

        self.assertIsNotNone(vr.ler_politica(politica(lista(b"nvidia_modeset", b"pci:v000010DE*")), 7, 1, 42))
        self.assertIsNotNone(vr.ler_politica(politica(lista()), 7, 1, 42))
        for ruim in (b"*", b"", b"pci:v*d*", b"a?b", b"a[b]", b"a]", b"a\\b", b"nvidia-modeset", b"a b", b"a**"):
            with self.subTest(padrao=ruim):
                self.assertIsNone(vr.ler_politica(politica(lista(ruim)), 7, 1, 42))
        self.assertIsNone(vr.ler_politica(politica(lista(b"b*", b"a*")), 7, 1, 42))  # fora de ordem
        self.assertIsNone(vr.ler_politica(politica(lista(b"a*", b"a*")), 7, 1, 42))  # repetido

    def test_cobertura_de_alias_e_conservadora(self):
        padroes = (b"nvidia_modeset", b"pci:v000010DE*")
        sim = (b"pci:v000010DEd*sv*sd*bc03sc00i00*", b"pci:v000010DE", b"pci:v000010DEd[12]", b"nvidia-modeset")
        nao = (b"", b"ext4", b"fs-ext4", b"pci:v*d*", b"pci:v0000*", b"pci:v000010D?", b"nvidia_modeset*",
               b"pci:v00008086d*", b"pci\\:v000010DE",
               b"pci:v000010DE\nalias fs-ext4 x", b"pci:v000010DE x", b"pci:v000010DE\x80")
        for alias in sim:
            self.assertTrue(vr.alias_coberto(padroes, alias), alias)
        for alias in nao:
            self.assertFalse(vr.alias_coberto(padroes, alias), alias)
        self.assertFalse(vr.alias_coberto((), b"pci:v000010DE"))


if __name__ == "__main__":
    unittest.main()
