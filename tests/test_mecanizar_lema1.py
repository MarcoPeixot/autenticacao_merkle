"""Lema 1 verificado pelo z3 (``tools/mecanizar_lema1.py``). Sem o z3, os testes são pulados."""

import unittest

from tools import mecanizar_lema1 as m


@unittest.skipIf(m.z3 is None, "precisa do z3-solver: uv run --with z3-solver python -m unittest")
class Lema1(unittest.TestCase):
    def test_o_lema_vale_nos_tamanhos_de_borda(self):
        for n in (1, 2, 3, 4, 5, 8, 9, 17, 32):
            with self.subTest(n=n):
                self.assertFalse(m.procurar(n))

    def test_sem_a_posicao_na_folha_ha_aceitacao_sem_colisao(self):
        for n in (1, 2, 3, 8, 17):
            with self.subTest(n=n):
                self.assertTrue(m.procurar(n, com_posicao=False))

    def test_o_modelo_aceita_a_prova_honesta(self):
        for n in (1, 2, 3, 8, 17):
            with self.subTest(n=n):
                self.assertTrue(m.procurar(n, sanidade=True))


class SemZ3(unittest.TestCase):
    def test_profundidade_da_spec(self):
        self.assertEqual([m.profundidade(n) for n in (1, 2, 3, 4, 5, 8, 9, 32)], [1, 1, 2, 2, 3, 3, 4, 5])


if __name__ == "__main__":
    unittest.main()
