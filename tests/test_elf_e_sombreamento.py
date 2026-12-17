"""Testes específicos para ELF `.modinfo`/`.gnu.linkonce.this_module`, AMKI e ataque do `ext4`."""

import hashlib
import unittest

from ref.elf_modulo import canonicalizar_nome, ler_metadados_elf, montar_modulo_elf
from ref.varias_raizes import calcular_id_kernel


class MetadadosELF(unittest.TestCase):
    def test_elf64_e_elf32_little_e_big_endian(self):
        for elf32 in (False, True):
            for be in (False, True):
                with self.subTest(elf32=elf32, big_endian=be):
                    mod = montar_modulo_elf("nvidia-modeset", licenca="Dual MIT/GPL", elf32=elf32, big_endian=be)
                    meta = ler_metadados_elf(mod)
                    self.assertIsNotNone(meta)
                    self.assertEqual(meta.nome, "nvidia_modeset")
                    self.assertFalse(meta.proprietario)
                    self.assertFalse(meta.livepatch)

    def test_preserva_maiusculas_como_xt_DSCP(self):
        mod = montar_modulo_elf("xt_DSCP", licenca="GPL")
        self.assertEqual(ler_metadados_elf(mod).nome, "xt_DSCP")
        self.assertEqual(canonicalizar_nome("xt-DSCP"), "xt_DSCP")

    def test_recusa_divergencia_entre_modinfo_e_this_module(self):
        mod = montar_modulo_elf("nvidia", nome_this_module="ext4", licenca="GPL")
        self.assertIsNone(ler_metadados_elf(mod))

    def test_recusa_nome_duplicado_e_ausencia_de_modinfo(self):
        self.assertIsNone(ler_metadados_elf(montar_modulo_elf("nvidia", duplicar_nome=True)))
        self.assertIsNone(ler_metadados_elf(montar_modulo_elf("nvidia", sem_modinfo=True)))
        self.assertIsNone(ler_metadados_elf(b"nao e um arquivo elf"))

    def test_detecta_proprietario_e_livepatch(self):
        prop = ler_metadados_elf(montar_modulo_elf("nvidia", licenca="Proprietary"))
        self.assertTrue(prop.proprietario)
        self.assertFalse(prop.livepatch)

        sem_licenca = ler_metadados_elf(montar_modulo_elf("nvidia", licenca=None))
        self.assertTrue(sem_licenca.proprietario)

        lp = ler_metadados_elf(montar_modulo_elf("kpatch_cve", licenca="GPL v2", livepatch=True))
        self.assertFalse(lp.proprietario)
        self.assertTrue(lp.livepatch)

    def test_le_todos_os_alias_na_ordem(self):
        meta = ler_metadados_elf(montar_modulo_elf(
            "nvidia", extra_modinfo=("alias=pci:v000010DEd*", "alias=fs-ext4", "aliasx=nao", "alias=", "alias")))
        self.assertEqual(meta.aliases, (b"pci:v000010DEd*", b"fs-ext4", b"", b""))
        self.assertEqual(ler_metadados_elf(montar_modulo_elf("nvidia")).aliases, ())

    def test_fallback_para_this_module_quando_modinfo_nao_tem_name(self):
        mod = montar_modulo_elf(None, nome_this_module="zfs", licenca="Dual BSD/GPL")
        meta = ler_metadados_elf(mod)
        self.assertIsNotNone(meta)
        self.assertEqual(meta.nome, "zfs")
        self.assertFalse(meta.proprietario)


class IdentificadorKernelAMKI(unittest.TestCase):
    def test_deterministico_e_sensivel_a_todos_os_campos(self):
        vermagic = b"7.0.0-43-generic SMP preempt mod_unload modversions "
        build_id = hashlib.sha1(b"build").digest()
        raiz = hashlib.sha256(b"raiz").digest()
        base = calcular_id_kernel(vermagic, build_id, 13, raiz)
        self.assertEqual(len(base), 32)
        self.assertEqual(base, calcular_id_kernel(vermagic, build_id, 13, raiz))
        self.assertNotEqual(base, calcular_id_kernel(b"7.0.0-44-generic SMP ", build_id, 13, raiz))
        self.assertNotEqual(base, calcular_id_kernel(vermagic, hashlib.sha1(b"outro").digest(), 13, raiz))
        self.assertNotEqual(base, calcular_id_kernel(vermagic, build_id, 12, raiz))
        self.assertNotEqual(base, calcular_id_kernel(vermagic, build_id, 13, hashlib.sha256(b"outra").digest()))

    def test_valor_conhecido_montado_pela_especificacao(self):
        # Bytes montados à mão a partir de spec/README.md, sem passar pelo modelo.
        vermagic = b"7.0.0-43-generic SMP preempt mod_unload modversions "
        build_id = bytes(range(20))
        raiz = bytes([0xAB] * 32)
        entrada = (b"AMKI" + b"\x01" + len(vermagic).to_bytes(2, "big") + vermagic
                   + bytes([len(build_id)]) + build_id + (13).to_bytes(4, "big") + raiz)
        esperado = "217cd796acadd313c9d25157a7c8308c79c472284196c3543bf1cbcc54679b96"
        self.assertEqual(hashlib.sha256(entrada).hexdigest(), esperado)
        self.assertEqual(calcular_id_kernel(vermagic, build_id, 13, raiz).hex(), esperado)

    def test_recusa_entradas_invalidas(self):
        raiz = bytes(32)
        with self.assertRaises(ValueError):
            calcular_id_kernel(b"", b"\x01", 1, raiz)
        with self.assertRaises(ValueError):
            calcular_id_kernel(b"abc\x00def", b"\x01", 1, raiz)
        with self.assertRaises(ValueError):
            calcular_id_kernel(b"abc", b"", 1, raiz)
        with self.assertRaises(ValueError):
            calcular_id_kernel(b"abc", b"\x01", 1, bytes(31))


if __name__ == "__main__":
    unittest.main()
