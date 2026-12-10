"""Tabelas e gráficos do benchmark (``tools/tabelas_benchmark.py``), conferidos contra ``bench/dados/``."""

import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from tools import tabelas_benchmark as t

LINHAS = (
    "arquitetura,compilador,openssl,sistema,variante,ml_dsa,pacotes,modulos_por_pacote,modulos_kernel,rota,rodada,"
    "lote_us,complementares_us,autenticacao_complementar_bytes,pico_rss_bytes,estado_final_bytes,origem_modulos,id_kernel\n"
)


class Dados(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.grade, cls.cargas, cls.reais, cls.amb_grade, cls.amb_reais = t.carregar()

    def test_formula_de_bytes_confere_com_todos_os_dados(self):
        for nome, dados in (("grade", self.grade), ("cargas", self.cargas), ("reais", self.reais)):
            for (variante, conjunto, pacotes, descricao, origem), rotas in dados.items():
                for rota in t.ROTAS:
                    spec = rotas[rota].spec
                    esperado = t.bytes_esperados(conjunto, t.tamanhos(descricao, pacotes), spec=spec)
                    with self.subTest(dados=nome, chave=(variante, conjunto, pacotes, descricao), rota=rota):
                        self.assertEqual(rotas[rota].bytes_autenticacao, esperado[rota])

    def test_grade_completa_e_trinta_rodadas(self):
        self.assertEqual(len(self.grade), 2 * 3 * 5 * 4)
        for rotas in self.grade.values():
            self.assertEqual({len(g.tempos) for g in rotas.values()}, {30})

    def test_razoes_de_bytes_ponto_de_equilibrio(self):
        razao = lambda n: (  # noqa: E731
            t.chave_grade(self.grade, "padrao", 44, 1, n)["assinado"].bytes_autenticacao
            / t.chave_grade(self.grade, "padrao", 44, 1, n)["pacote"].bytes_autenticacao
        )
        self.assertEqual([round(razao(n), 2) for n in (1, 2, 5, 10)], [1.0, 1.97, 4.24, 6.67])

    def test_pacotes_reais_tem_os_modulos_do_corpus(self):
        por_nome = {t.NOME_REAL[k[4]]: (k[3], g) for k, g in self.reais.items()}
        self.assertEqual(por_nome["IPU6"][0], "14")
        self.assertEqual(por_nome["NVIDIA e ZFS"][0], "5+2")
        self.assertEqual(por_nome["IPU6, NVIDIA e ZFS"][0], "14+5+2")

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
                linhas.append(f"a,c,o,s,padrao,44,2,5,4230,pacote,{rodada},1,{us},777,1000,300,sinteticos,00\n")
            caminho.write_text("".join(linhas), encoding="utf-8")
            (chave, rotas), = t.ler(caminho).items()
        self.assertEqual(chave, ("padrao", 44, 2, "5", "sinteticos"))
        g = rotas["pacote"]
        self.assertEqual((g.bytes_autenticacao, g.rss, g.estado, g.bytes_modulos, g.spec), (777, 1000, 300, 0, "v2"))
        self.assertEqual(t.celula_ms(g), "0,03 (0,02–0,04)")


class Saidas(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.grade, cls.cargas, cls.reais, cls.amb_grade, cls.amb_reais = t.carregar()

    def test_documento_e_figuras_estao_em_dia_com_o_gerador(self):
        aviso = "rode: python3 -m tools.tabelas_benchmark --gravar"
        self.assertEqual(
            t.SAIDA.read_text(encoding="utf-8"),
            t.documento(self.grade, self.cargas, self.reais, self.amb_grade, self.amb_reais),
            aviso,
        )
        for nome, svg in t.figuras(self.grade, self.reais).items():
            self.assertEqual((t.FIGURAS / nome).read_text(encoding="utf-8"), svg, f"{nome}: {aviso}")

    def test_figuras_sao_svg_validos_sem_sobreposicao_de_rotulos(self):
        for nome, svg in t.figuras(self.grade, self.reais).items():
            with self.subTest(figura=nome):
                raiz = ET.fromstring(svg)
                self.assertTrue(raiz.tag.endswith("svg"))
                dicas = [e for e in raiz.iter() if e.tag.endswith("title")]
                self.assertGreater(len(dicas), 6)
                # Verifica que rótulos de fim de curva na mesma coluna x não se sobrepõem (>= 20px).
                por_x = {}
                for elem in raiz.iter():
                    if elem.tag.endswith("text") and "rotulo-serie" in elem.attrib.get("class", ""):
                        x = float(elem.attrib["x"])
                        y = float(elem.attrib["y"])
                        por_x.setdefault(round(x), []).append(y)
                for x, ys in por_x.items():
                    ys.sort()
                    for a, b in zip(ys, ys[1:]):
                        self.assertGreaterEqual(b - a, 20.0, f"{nome} x={x}: rótulos sobrepostos ({a} vs {b})")

    def test_documento_cita_cada_figura_que_existe(self):
        texto = t.SAIDA.read_text(encoding="utf-8")
        for nome in t.figuras(self.grade, self.reais):
            self.assertIn(f"figuras/{nome}", texto)


if __name__ == "__main__":
    unittest.main()
