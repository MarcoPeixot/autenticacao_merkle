"""Tabelas e gráficos da S3 (``tools/tabelas_s3.py``), conferidos contra os dados brutos de ``bench/dados/s3/``."""

import csv
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from tools import tabelas_s3 as t

RAIZ = Path(__file__).resolve().parent.parent
LINHAS = (
    "arquitetura,compilador,openssl,sistema,variante,ml_dsa,pacotes,modulos_por_pacote,modulos_kernel,rota,rodada,"
    "lote_us,complementares_us,autenticacao_complementar_bytes,pico_rss_bytes,estado_final_bytes\n"
)


class Dados(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.grade, cls.cargas, cls.reais, cls.ambiente = t.carregar()

    def test_formula_de_bytes_confere_com_todos_os_dados(self):
        for nome, dados in (("grade", self.grade), ("cargas", self.cargas), ("reais", self.reais)):
            for (variante, conjunto, pacotes, descricao, origem), rotas in dados.items():
                esperado = t.bytes_esperados(conjunto, t.tamanhos(descricao, pacotes))
                for rota in t.ROTAS:
                    with self.subTest(dados=nome, chave=(variante, conjunto, pacotes, descricao), rota=rota):
                        self.assertEqual(rotas[rota].bytes_autenticacao, esperado[rota])

    def test_grade_completa_e_trinta_rodadas(self):
        self.assertEqual(len(self.grade), 2 * 3 * 5 * 4)  # variante, ML-DSA, pacotes, módulos por pacote
        for rotas in self.grade.values():
            self.assertEqual({len(g.tempos) for g in rotas.values()}, {30})

    def test_razoes_de_bytes_do_plano(self):
        razao = lambda n: (  # noqa: E731
            self.grade[("padrao", 44, 1, str(n), "")]["assinado"].bytes_autenticacao
            / self.grade[("padrao", 44, 1, str(n), "")]["pacote"].bytes_autenticacao
        )
        self.assertEqual([round(razao(n), 2) for n in (1, 2, 5, 10)], [1.0, 1.97, 4.24, 6.66])

    def test_pacotes_reais_tem_os_modulos_do_corpus(self):
        por_nome = {t.NOME_REAL[k[4]]: (k[3], g) for k, g in self.reais.items()}
        self.assertEqual(por_nome["IPU6"][0], "14")
        self.assertEqual(por_nome["NVIDIA e ZFS"][0], "5+2")
        self.assertEqual(por_nome["IPU6, NVIDIA e ZFS"][0], "14+5+2")

    def test_reproduz_a_tabela_feita_a_mao_do_readme(self):
        ipu6 = next(g for k, g in self.reais.items() if k[4] == "reais:ipu6")
        self.assertEqual((ipu6["pacote"].bytes_autenticacao, ipu6["assinado"].bytes_autenticacao), (4366, 35798))
        self.assertEqual([t.ms(t.mediana(ipu6[r])) for r in t.ROTAS], ["0,71", "2,17"])

    def test_enderecos_custam_o_mesmo(self):
        for rota, razoes in t.razoes_de_enderecos(self.grade).items():
            with self.subTest(rota=rota):
                self.assertEqual(len(razoes), 3 * 5 * 4)
                self.assertTrue(all(0.7 < r < 1.4 for r in razoes), (min(razoes), max(razoes)))


class Leitura(unittest.TestCase):
    def test_mediana_e_quartis_de_um_csv_pequeno(self):
        with tempfile.TemporaryDirectory() as pasta:
            caminho = Path(pasta) / "d.csv"
            linhas = [LINHAS]
            for rodada, us in enumerate((10, 20, 30, 40, 50), start=1):
                linhas.append(f"a,c,o,s,padrao,44,2,5,4230,pacote,{rodada},1,{us},777,1000,300\n")
            caminho.write_text("".join(linhas), encoding="utf-8")
            (chave, rotas), = t.ler(caminho).items()
        self.assertEqual(chave, ("padrao", 44, 2, "5", ""))
        g = rotas["pacote"]
        self.assertEqual((g.bytes_autenticacao, g.rss, g.estado, g.bytes_modulos), (777, 1000, 300, 0))
        self.assertEqual(t.celula_ms(g), "0,03 (0,02–0,04)")


class Saidas(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.grade, cls.cargas, cls.reais, cls.ambiente = t.carregar()

    def test_documento_e_figuras_estao_em_dia_com_o_gerador(self):
        aviso = "rode: python3 -m tools.tabelas_s3 --gravar"
        self.assertEqual(t.SAIDA.read_text(encoding="utf-8"), t.documento(self.grade, self.cargas, self.reais, self.ambiente), aviso)
        for nome, svg in t.figuras(self.grade, self.reais).items():
            self.assertEqual((t.FIGURAS / nome).read_text(encoding="utf-8"), svg, f"{nome}: {aviso}")

    def test_figuras_sao_svg_validos_com_titulo_e_dica_em_cada_marca(self):
        for nome, svg in t.figuras(self.grade, self.reais).items():
            with self.subTest(figura=nome):
                raiz = ET.fromstring(svg)
                self.assertTrue(raiz.tag.endswith("svg"))
                dicas = [e for e in raiz.iter() if e.tag.endswith("title")]
                self.assertGreater(len(dicas), 6)

    def test_documento_cita_cada_figura_que_existe(self):
        texto = t.SAIDA.read_text(encoding="utf-8")
        for nome in t.figuras(self.grade, self.reais):
            self.assertIn(f"figuras/{nome}", texto)


if __name__ == "__main__":
    unittest.main()
