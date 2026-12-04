"""O modelo de várias raízes (``ref/mrauth.py``), sem precisar de OpenSSL.

As assinaturas aqui são zeros e a verificação ML-DSA é de mentira: o que se
testa é a lógica das regras, do estado e do comprovante. As assinaturas de
verdade ficam nos vetores (``tests/test_vetores_varias_raizes.py``).
"""

import hashlib
import struct
import unittest

from ref import mrauth as M
from ref.ml_dsa import chave_publica_em_der
from tools import conjuntos
from tools.mutar_verificador import MUTACOES
from tools.testar_mrauth import COMPONENTE, KERNEL, MODULOS, montar_prova

ASSINATURA = bytes(2420)  # ML-DSA-44
CHAVE = {n: bytes([n]) * 1312 for n in range(4)}


class Mentiroso:
    """Aceita tudo, ou só o que a lista manda aceitar, e conta quantas vezes foi chamado."""

    def __init__(self, resposta=True):
        self.resposta = resposta
        self.chamadas = 0

    def verificar(self, conjunto, publica, mensagem, assinatura):
        self.chamadas += 1
        return self.resposta


def politica(permissoes=3, arvores=((1, (7,)), (2, (3,)))):
    autoridades = {n: (CHAVE[n], [(a, COMPONENTE, permissoes) for a in ts]) for n, ts in arvores}
    return conjuntos.politica(44, CHAVE[0], autoridades)


def tabela(versao=1, geracoes=()):
    return conjuntos.corpo_revogacao(versao, dict(geracoes)) + ASSINATURA


def manifesto(arvore=7, autoridade=1, versao=1, geracao=2, permissoes=1, modulos=MODULOS, formato=1, kernel=KERNEL):
    raiz, niveis, prova = montar_prova(arvore, COMPONENTE, geracao, formato, modulos)
    corpo = struct.pack(">4sBIIQ32sIB32sQ", b"AMMF", formato, arvore, autoridade, versao, kernel,
                        len(modulos), niveis, raiz, permissoes)  # fmt: skip
    return corpo + ASSINATURA, prova, raiz


def estado_inicial(**kw):
    return M.iniciar(politica(), tabela(**kw), verificador=Mentiroso()).estado_novo


def aceitar(estado, man, prova, modulo=MODULOS[-1], geracao=2, verificador=None, **kw):
    return M.verificar_complementar(politica(), estado, KERNEL, man, COMPONENTE, geracao, modulo, prova,
                                    verificador=verificador or Mentiroso(), **kw)  # fmt: skip


class Formulas(unittest.TestCase):
    def test_folha_e_nos_iguais_aos_das_ferramentas(self):
        for arvore, pos, geracao in ((1, 0, 1), (7, 5, 2), (0xFFFFFFFF, 0xFFFFFFFF, 2**64 - 1)):
            with self.subTest(arvore=arvore, pos=pos):
                self.assertEqual(M.folha_complementar(arvore, pos, 42, geracao, b"m"),
                                 conjuntos.folha_complementar(arvore, 42, geracao)(pos, b"m"))  # fmt: skip
        self.assertEqual(M.no_com_endereco(7, 2, 3, b"a" * 32, b"b" * 32),
                         conjuntos.no_com_endereco(7, 2, 3, b"a" * 32, b"b" * 32))  # fmt: skip

    def test_profundidade_minima_um(self):
        self.assertEqual([M.profundidade(n) for n in (0, 1, 2, 3, 4, 5, 8, 9)], [1, 1, 1, 2, 2, 3, 3, 4])

    def test_chave_publica_em_der(self):
        for conjunto, (publica, _) in M.TAMANHOS.items():
            der = chave_publica_em_der(conjunto, bytes(publica))
            self.assertEqual(len(der), publica + 22)
            self.assertEqual(der[:4], bytes([0x30, 0x82]) + struct.pack(">H", publica + 18))
            # AlgorithmIdentifier com o OID 2.16.840.1.101.3.4.3.<17, 18 ou 19>, depois o BIT STRING da chave.
            self.assertEqual(der[4:16].hex(), "300b060960864801650304 03".replace(" ", ""))
            self.assertEqual(der[16], {44: 17, 65: 18, 87: 19}[conjunto])
            self.assertEqual(der[17:22], bytes([0x03, 0x82]) + struct.pack(">H", publica + 1) + b"\x00")


class Fraquezas(unittest.TestCase):
    def test_uma_por_mutacao_do_c_com_o_mesmo_texto(self):
        self.assertEqual([(f.regras, f.violacao, f.descricao) for f in M.FRAQUEZAS.values()],
                         [(m.regras, m.violacao, m.descricao) for m in MUTACOES])  # fmt: skip

    def test_so_a_redundante_do_c_e_redundante(self):
        no_c = {m.descricao for m in MUTACOES if m.sobrevive_porque}
        no_modelo = {M.FRAQUEZAS[n].descricao for n in M.FRAQUEZAS_REDUNDANTES}
        self.assertEqual(no_c, no_modelo)


class Estado(unittest.TestCase):
    def test_provisionado_no_formato_1_e_sem_versoes(self):
        estado = estado_inicial()
        self.assertEqual(estado[:5], b"AMES\x01")
        e = M.ler_estado(estado, 2420)
        self.assertEqual((e.largura, e.registros), (44, []))

    def test_primeira_aceitacao_leva_ao_formato_2_com_comprovante(self):
        man, prova, raiz = manifesto()
        d = aceitar(estado_inicial(), man, prova)
        self.assertEqual((d.motivo, d.raiz, d.autoridade), (M.OK, raiz, 1))
        e = M.ler_estado(d.estado_novo, 2420)
        self.assertEqual(e.largura, 76)
        registro = e.registro(7)
        self.assertEqual(M.u64(registro, 4), 1)
        self.assertEqual(registro[12:44], hashlib.sha256(man[:98]).digest())
        self.assertEqual(registro[44:], M.comprovante_manifesto(44, CHAVE[1], man))

    def test_registros_ficam_em_ordem_de_arvore_e_a_versao_substitui(self):
        tab = tabela()
        r = lambda arvore, versao: struct.pack(">IQ", arvore, versao) + bytes(32)  # noqa: E731
        base = M.montar_estado(tab, 44, [r(3, 1), r(9, 1)], M.VersaoAceita(5, 2, bytes(32), None))
        self.assertEqual([M.u32(x) for x in M.ler_estado(base, 2420).registros], [3, 5, 9])
        trocado = M.montar_estado(tab, 44, M.ler_estado(base, 2420).registros, M.VersaoAceita(5, 7, bytes(32), bytes(32)))
        e = M.ler_estado(trocado, 2420)
        self.assertEqual([(M.u32(x), M.u64(x, 4)) for x in e.registros], [(3, 1), (5, 7), (9, 1)])
        self.assertEqual(e.largura, 76)
        self.assertEqual(e.registros[0][44:], bytes(32))  # os antigos ganham comprovante zerado

    def test_sem_comprovante_o_formato_nao_muda(self):
        e2 = M.montar_estado(tabela(), 76, [], M.VersaoAceita(5, 1, bytes(32), None))
        self.assertEqual(e2[:5], b"AMES\x02")
        self.assertEqual(M.montar_estado(tabela(), 44, [], None)[:5], b"AMES\x01")

    def test_leitor_recusa_estado_malformado(self):
        estado = estado_inicial()
        for ruim in (estado[:-1], estado + b"\x00", b"AMEX" + estado[4:], estado[:4] + b"\x03" + estado[5:], b""):
            self.assertIsNone(M.ler_estado(ruim, 2420))
        com_zero = conjuntos.estado(tabela(), {7: (0, bytes(32))})
        self.assertIsNone(M.ler_estado(com_zero, 2420))


class Reaproveitamento(unittest.TestCase):
    def test_assinatura_so_na_primeira_vez(self):
        man, prova, _ = manifesto()
        _, _, outra = montar_prova(7, COMPONENTE, 2, 1, posicao=0)
        v = Mentiroso()
        d1 = aceitar(estado_inicial(), man, prova, verificador=v)
        d2 = aceitar(d1.estado_novo, man, outra, MODULOS[0], verificador=v)
        self.assertEqual((d1.assinaturas, d2.assinaturas, v.chamadas), (1, 0, 1))
        self.assertEqual((d2.motivo, d2.estado_novo), (M.OK, None))

    def test_outra_assinatura_do_mesmo_corpo_pede_nova_verificacao(self):
        man, prova, _ = manifesto()
        d1 = aceitar(estado_inicial(), man, prova)
        reassinado = man[:98] + bytes([1]) * 2420
        d2 = aceitar(d1.estado_novo, reassinado, prova)
        self.assertEqual((d2.motivo, d2.assinaturas), (M.OK, 1))
        self.assertIsNotNone(d2.estado_novo)

    def test_assinatura_invalida_recusa_e_nao_grava(self):
        man, prova, _ = manifesto()
        d = aceitar(estado_inicial(), man, prova, verificador=Mentiroso(False))
        self.assertEqual((d.motivo, d.autoridade, d.estado_novo), (M.ASSINATURA_INVALIDA, 0, None))

    def test_sem_verificador_e_erro_criptografico(self):
        man, prova, _ = manifesto()
        d = M.verificar_complementar(politica(), estado_inicial(), KERNEL, man, COMPONENTE, 2, MODULOS[-1], prova)
        self.assertEqual(d.motivo, M.ERRO_CRIPTOGRAFICO)

    def test_politica_e_revogacao_valem_a_cada_modulo(self):
        man, prova, _ = manifesto()
        d1 = aceitar(estado_inicial(), man, prova)
        sem_permissao = M.verificar_complementar(politica(permissoes=0), d1.estado_novo, KERNEL, man, COMPONENTE, 2,
                                                 MODULOS[-1], prova, verificador=Mentiroso())  # fmt: skip
        self.assertEqual((sem_permissao.motivo, sem_permissao.assinaturas), (M.PERMISSAO_NEGADA, 0))
        nova = M.atualizar_revogacao(politica(), d1.estado_novo, tabela(2, [(COMPONENTE, 3)]), verificador=Mentiroso())
        self.assertEqual(nova.motivo, M.OK)
        revogado = aceitar(nova.estado_novo, man, prova)
        self.assertEqual((revogado.motivo, revogado.assinaturas), (M.REVOGADO, 0))

    def test_estado_legado_migra_na_primeira_aceitacao(self):
        man, prova, _ = manifesto()
        legado = conjuntos.estado(tabela(), {7: (1, hashlib.sha256(man[:98]).digest())})
        d1 = aceitar(legado, man, prova)
        self.assertEqual((d1.motivo, d1.assinaturas, d1.estado_novo[:5]), (M.OK, 1, b"AMES\x02"))
        self.assertEqual(aceitar(d1.estado_novo, man, prova).assinaturas, 0)


class Regras(unittest.TestCase):
    def setUp(self):
        self.man, self.prova, _ = manifesto()
        self.estado = estado_inicial()

    def decidir(self, man=None, prova=None, **kw):
        return aceitar(kw.pop("estado", self.estado), self.man if man is None else man,
                       self.prova if prova is None else prova, **kw)  # fmt: skip

    def test_ordem_das_checagens(self):
        # kernel errado vence a prova errada: R2 vem antes de R7 e R3.
        d = M.verificar_complementar(politica(), self.estado, bytes(32), self.man, COMPONENTE, 2, b"x", self.prova[:-1],
                                     verificador=Mentiroso())  # fmt: skip
        self.assertEqual(d.motivo, M.KERNEL_INCOMPATIVEL)
        # a prova curta vence a posição inválida: o tamanho vem antes.
        d = self.decidir(prova=struct.pack(">I", 99) + self.prova[4:-1])
        self.assertEqual(d.motivo, M.ENOPKG)

    def test_recusas_de_prova(self):
        casos = {
            "curta": (self.prova[:-32], M.ENOPKG),
            "alongada": (self.prova + bytes(32), M.ENOPKG),
            "vazia": (b"", M.ENOPKG),
            "posicao": (struct.pack(">I", len(MODULOS)) + self.prova[4:], M.POSICAO_INVALIDA),
        }
        for nome, (prova, motivo) in casos.items():
            with self.subTest(nome):
                self.assertEqual(self.decidir(prova=prova).motivo, motivo)

    def test_formato_do_manifesto_acompanha_a_variante(self):
        self.assertEqual(self.decidir(variante="enderecos").motivo, M.FORMATO_INVALIDO)
        man2, prova2, _ = manifesto(formato=2)
        self.assertEqual(self.decidir(man2, prova2, variante="enderecos").motivo, M.OK)
        self.assertEqual(self.decidir(man2, prova2).motivo, M.FORMATO_INVALIDO)

    def test_rollback_e_mesma_versao(self):
        v2, _, _ = manifesto(versao=2)
        e2 = aceitar(self.estado, v2, self.prova).estado_novo
        self.assertEqual(self.decidir(estado=e2).motivo, M.ROLLBACK)  # versão 1 depois da 2
        outro, _, _ = manifesto(versao=2, permissoes=3)
        self.assertEqual(self.decidir(outro, estado=e2).motivo, M.ROLLBACK)  # outro manifesto, mesma versão

    def test_revogacao_so_sobe(self):
        e = M.atualizar_revogacao(politica(), self.estado, tabela(2, [(COMPONENTE, 3)]), verificador=Mentiroso()).estado_novo
        casos = {
            "regressiva": (tabela(3), M.REVOGACAO_REGRESSIVA),
            "antiga": (tabela(1, [(COMPONENTE, 3)]), M.ROLLBACK),
            "mesma versao, outros minimos": (tabela(2, [(COMPONENTE, 4)]), M.ROLLBACK),
            "mesma tabela": (tabela(2, [(COMPONENTE, 3)]), M.OK),
        }
        for nome, (nova, motivo) in casos.items():
            with self.subTest(nome):
                d = M.atualizar_revogacao(politica(), e, nova, verificador=Mentiroso())
                self.assertEqual(d.motivo, motivo)
                self.assertIsNone(d.estado_novo)

    def test_iniciar_nao_sobrescreve_estado(self):
        d = M.iniciar(politica(), tabela(), estado_existente=True, verificador=Mentiroso())
        self.assertEqual((d.motivo, d.assinaturas), (M.ESTADO_EXISTENTE, 0))

    def test_linha_de_saida(self):
        man, prova, raiz = manifesto()
        d = self.decidir()
        self.assertEqual(d.linha(), f"OK {raiz.hex()} 1")
        self.assertEqual(d.linha(com_raiz=False), "OK - 1")
        self.assertEqual(M.Decisao(M.KERNEL_INCOMPATIVEL).linha(), "KERNEL_INCOMPATIVEL - -")


class Politica(unittest.TestCase):
    def test_arvore_sem_dono_e_ambigua(self):
        p = M.ler_politica(politica(arvores=((1, (7,)), (2, (7,)))), 7, 1, COMPONENTE)
        self.assertTrue(p.autoriza_arvore and p.arvore_ambigua)
        p = M.ler_politica(politica(), 9, 1, COMPONENTE)
        self.assertFalse(p.autoriza_arvore or p.arvore_ambigua)

    def test_leitor_recusa_politica_malformada(self):
        p = politica()
        for ruim in (p + b"\x00", p[:-1], p[:5] + bytes([99]) + p[6:], b"AMPO\x01", b"AMPX" + p[4:]):
            self.assertIsNone(M.ler_politica(ruim, 7, 1, COMPONENTE))


class LinhaDeBase(unittest.TestCase):
    def declaracao(self, modulo, versao=1, geracao=2, kernel=KERNEL):
        corpo = conjuntos.corpo_declaracao_modulo(7, 1, versao, kernel, 1, bytes(32), COMPONENTE, geracao, modulo)
        return corpo + ASSINATURA

    def test_sempre_confere_a_assinatura(self):
        v = Mentiroso()
        estado = estado_inicial()
        for _ in range(3):
            d = M.verificar_modulo_assinado(politica(), estado, KERNEL, self.declaracao(MODULOS[0]), MODULOS[0], verificador=v)
            estado = d.estado_novo or estado
            self.assertEqual((d.motivo, d.assinaturas, d.raiz), (M.OK, 1, None))
        self.assertEqual(v.chamadas, 3)

    def test_hash_do_modulo_e_estado_sem_comprovante(self):
        v = Mentiroso()
        d = M.verificar_modulo_assinado(politica(), estado_inicial(), KERNEL, self.declaracao(MODULOS[0]), MODULOS[1], verificador=v)
        self.assertEqual(d.motivo, M.ENOKEY)
        ok = M.verificar_modulo_assinado(politica(), estado_inicial(), KERNEL, self.declaracao(MODULOS[0]), MODULOS[0], verificador=v)
        self.assertEqual(M.ler_estado(ok.estado_novo, 2420).largura, 44)


if __name__ == "__main__":
    unittest.main()
