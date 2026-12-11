"""Estatísticas do benchmark (``tools/estatisticas_benchmark.py``)."""

import unittest

from tools import estatisticas_benchmark as e


class Estatisticas(unittest.TestCase):
    def test_ajuste_recupera_os_coeficientes(self):
        pontos = [(p, p * n, 80 * p + 5 * p * n) for p in (1, 2, 4, 8, 16) for n in (1, 2, 5, 10)]
        alfa, beta, r2 = e.ajuste(pontos)
        self.assertAlmostEqual(alfa, 80)
        self.assertAlmostEqual(beta, 5)
        self.assertAlmostEqual(r2, 1)

    def test_ic_de_series_constantes_e_a_propria_razao(self):
        self.assertEqual(e.ic_da_razao([2.0] * 30, [5.0] * 30, "x"), (2.5, 2.5))

    def test_ic_sai_igual_com_a_mesma_semente(self):
        pacote = [100.0 + (i * 7) % 13 for i in range(30)]
        assinado = [400.0 + (i * 5) % 11 for i in range(30)]
        self.assertEqual(e.ic_da_razao(pacote, assinado, "a"), e.ic_da_razao(pacote, assinado, "a"))
        lo, hi = e.ic_da_razao(pacote, assinado, "a")
        self.assertLess(lo, hi)

    def test_rodada_lenta(self):
        self.assertEqual(e.rodadas_lentas([10.0] * 28 + [10.5, 50.0]), 2)
        self.assertEqual(e.rodadas_lentas([float(i) for i in range(30)]), 0)


if __name__ == "__main__":
    unittest.main()
