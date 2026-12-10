"""Testes de ``tools/conjuntos.py``: formatos binários v2, árvores e tabela de tamanhos."""

import hashlib
import struct
import unittest
from pathlib import Path

from ref.merkle import MerkleTree, hash_entry
from ref.varias_raizes import DECLARACAO_MODULO_BYTES, MANIFESTO_BYTES, VERSAO_BYTES
from tools import conjuntos
from tools.conjuntos import (
    AGORA,
    EXPIRA_MANIFESTO,
    EXPIRA_REVOGACAO,
    KERNEL,
    ArvoreComEnderecos,
    SoTamanho,
    arvore_complementar,
    corpo_manifesto,
    documento,
    folha_complementar,
    medir,
    modulos_elf_sinteticos,
    montar_metadados,
    montar_pacotes,
    no_com_endereco,
    texto_csv,
)
from tools.testar_mrauth import montar_prova

RAIZ = Path(__file__).resolve().parent.parent


def subir(prova, folha, arvore=None):
    """Sobe uma prova como o verificador em C: nó do patch, ou com endereço se ``arvore`` vier."""
    (pos,) = struct.unpack(">I", prova[:4])
    atual = folha
    irmaos = [prova[4 + 32 * i : 36 + 32 * i] for i in range((len(prova) - 4) // 32)]
    for nivel, irmao in enumerate(irmaos):
        esquerdo, direito = (atual, irmao) if pos & 1 == 0 else (irmao, atual)
        atual = hash_entry(esquerdo, direito) if arvore is None else no_com_endereco(arvore, nivel, pos >> 1, esquerdo, direito)
        pos >>= 1
    return atual


class FolhaComplementar(unittest.TestCase):
    def test_conferida_na_mao(self):
        esperado = hashlib.sha256(struct.pack(">BIIIQ", 3, 7, 5, 42, 2) + b"modulo").digest()
        self.assertEqual(folha_complementar(7, 42, 2)(5, b"modulo"), esperado)


class ArvoresComplementares(unittest.TestCase):
    def test_padrao_igual_ao_modelo_com_a_folha_complementar(self):
        for n in (1, 2, 3, 8, 13):
            with self.subTest(n=n):
                mods = modulos_elf_sinteticos(n)
                gerada = arvore_complementar("padrao", 7, 42, 2, mods)
                modelo = MerkleTree(mods, leaf_hash=folha_complementar(7, 42, 2))
                self.assertEqual(gerada.root, modelo.root)
                self.assertEqual([gerada.proof(i) for i in range(n)], [modelo.proof(i) for i in range(n)])

    def test_igual_as_provas_dos_testes_do_c(self):
        for variante, formato in conjuntos.VARIANTES.items():
            for n in range(1, 10):
                with self.subTest(variante=variante, n=n):
                    mods = modulos_elf_sinteticos(n)
                    gerada = arvore_complementar(variante, 7, 42, 2, mods)
                    self.assertEqual((gerada.root.hash, gerada.root.levels, gerada.proof(n - 1)),
                                     montar_prova(7, 42, 2, formato, mods))

    def test_toda_prova_com_enderecos_sobe_ate_a_raiz(self):
        for n in (1, 2, 3, 5, 8, 17):
            mods = modulos_elf_sinteticos(n)
            arvore = ArvoreComEnderecos(9, [folha_complementar(9, 1, 1)(i, m) for i, m in enumerate(mods)])
            for i, mod in enumerate(mods):
                with self.subTest(n=n, posicao=i):
                    folha = folha_complementar(9, 1, 1)(i, mod)
                    self.assertEqual(subir(arvore.proof(i), folha, arvore=9), arvore.root.hash)

    def test_endereco_muda_a_raiz(self):
        mods = modulos_elf_sinteticos(8)
        self.assertNotEqual(arvore_complementar("padrao", 7, 1, 1, mods).root,
                            arvore_complementar("enderecos", 7, 1, 1, mods).root)
        self.assertNotEqual(arvore_complementar("enderecos", 7, 1, 1, mods).root,
                            arvore_complementar("enderecos", 8, 1, 1, mods).root)

    def test_arvore_sem_folhas(self):
        with self.assertRaises(ValueError):
            ArvoreComEnderecos(1, [])


class FormatosV2(unittest.TestCase):
    """Posições e tamanhos da especificação v2 (`spec/README.md` e `verifier/formatos.c`)."""

    def setUp(self):
        self.arvores = montar_pacotes("padrao", 3, 5)

    def test_manifesto_tem_106_bytes_nos_lugares_do_verificador(self):
        arvore = self.arvores[1]
        corpo = corpo_manifesto(1, arvore)
        self.assertEqual(len(corpo), MANIFESTO_BYTES)
        self.assertEqual(corpo[:5], b"AMMF\x01")
        self.assertEqual(struct.unpack(">II", corpo[5:13]), (2, 2))
        self.assertEqual(struct.unpack(">QQ", corpo[13:29]), (1, EXPIRA_MANIFESTO))
        self.assertEqual(corpo[29:61], KERNEL)
        self.assertEqual(struct.unpack(">I", corpo[61:65])[0], 5)
        self.assertEqual(corpo[65], arvore.raiz.levels)
        self.assertEqual(corpo[66:98], arvore.raiz.hash)
        self.assertEqual(struct.unpack(">Q", corpo[98:106])[0], 1)

    def test_tamanhos_por_conjunto(self):
        for conjunto, (chave, assinatura) in {44: (1312, 2420), 65: (1952, 3309), 87: (2592, 4627)}.items():
            with self.subTest(conjunto=conjunto):
                meta = montar_metadados("padrao", self.arvores, conjunto, SoTamanho(conjunto))
                self.assertEqual(sorted(meta.manifestos), [1, 2, 3])
                self.assertTrue(all(len(m) == MANIFESTO_BYTES + assinatura for m in meta.manifestos.values()))
                self.assertEqual(len(meta.revogacao), 25 + 3 * 12 + assinatura)
                self.assertEqual(len(meta.estado), 17 + len(meta.revogacao) + 4 + 3 * VERSAO_BYTES)
                self.assertEqual(meta.politica[:6], b"AMPO\x02" + bytes([conjunto]))
                self.assertEqual(meta.estado[:5], b"AMES\x03")
                self.assertEqual(struct.unpack_from(">Q", meta.estado, 5)[0], AGORA)
                self.assertEqual(struct.unpack_from(">Q", meta.revogacao, 13)[0], EXPIRA_REVOGACAO)

    def test_estado_guarda_resumo_e_comprovante(self):
        meta = montar_metadados("padrao", self.arvores, 44, SoTamanho(44))
        registros = meta.estado[17 + len(meta.revogacao) + 4:]
        self.assertEqual(registros[:12], struct.pack(">IQ", 1, 1))
        self.assertEqual(registros[12:44], hashlib.sha256(corpo_manifesto(1, self.arvores[0])).digest())
        self.assertEqual(len(registros), 3 * VERSAO_BYTES)

    def test_variante_com_enderecos_usa_formato_2(self):
        meta = montar_metadados("enderecos", self.arvores, 44, SoTamanho(44))
        self.assertTrue(all(m[:5] == b"AMMF\x02" for m in meta.manifestos.values()))

    def test_ponto_de_equilibrio_em_dois_modulos(self):
        linhas = {l["modulos_por_pacote"]: l for l in medir(["padrao"], [1], [1, 2, 5, 10], [44])}
        self.assertEqual(linhas[1]["autenticacao_pacote_bytes"], MANIFESTO_BYTES + 2420 + 36)
        self.assertEqual(linhas[1]["autenticacao_modulo_bytes"], DECLARACAO_MODULO_BYTES + 2420)
        self.assertAlmostEqual(linhas[2]["autenticacao_modulo_bytes"] / linhas[2]["autenticacao_pacote_bytes"], 1.9746, places=3)


class TabelaGravada(unittest.TestCase):
    def test_arquivos_em_dia_com_o_gerador(self):
        linhas = medir()
        aviso = "rode: python3 -m tools.conjuntos --gravar"
        self.assertEqual((RAIZ / "bench" / "conjuntos.csv").read_text(encoding="utf-8"), texto_csv(linhas), aviso)
        self.assertEqual((RAIZ / "docs" / "conjuntos.md").read_text(encoding="utf-8"), documento(linhas), aviso)


if __name__ == "__main__":
    unittest.main()
