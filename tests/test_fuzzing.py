"""As sementes do fuzzing (tools/fuzzing.py) no formato que verifier/fuzz.c lê. Não precisa de Docker."""

import struct
import unittest

from tools import fuzzing


class Sementes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sementes = fuzzing.sementes()

    def test_ha_sementes_de_todas_as_operacoes(self):
        self.assertEqual({s[0] for s in self.sementes}, {0, 1, 2, 3, 4})

    def test_modulos_sao_elf(self):
        for s in self.sementes:
            if s[0] == 0:
                self.assertEqual(s[1:5], b"\x7fELF")

    def test_os_cinco_campos_cabem_na_entrada(self):
        for s in self.sementes:
            if s[0] == 0:
                continue
            resto = s[fuzzing.CABECALHO:]
            for _ in range(5):
                (tamanho,) = struct.unpack(">I", resto[:4])
                self.assertLessEqual(tamanho, len(resto) - 4)
                resto = resto[4 + tamanho:]


if __name__ == "__main__":
    unittest.main()
