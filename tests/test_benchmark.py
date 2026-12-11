"""Testes de ``tools/benchmark.py``: pacotes sintéticos ELF, corpus AMKI e preparação pareada."""

import hashlib
import json
import struct
import tempfile
import unittest
from pathlib import Path

from ref.elf_modulo import ler_metadados_elf, montar_modulo_elf
from ref.varias_raizes import calcular_id_kernel
from tools import benchmark, conjuntos


class Benchmark(unittest.TestCase):
    def test_carga_mista_gera_modulos_elf_validos_e_distintos(self):
        carga = tuple(benchmark.pacotes_sinteticos((2, 5, 1)))
        self.assertEqual(tuple(map(len, carga)), (2, 5, 1))
        todos = [m for pacote in carga for m in pacote]
        self.assertEqual(len(set(todos)), 8)
        for mod in todos:
            self.assertIsNotNone(ler_metadados_elf(mod))
        self.assertEqual(tuple(benchmark.pacotes_sinteticos((2, 5, 1))), carga)

    def test_corpus_le_vermagic_build_id_e_preserva_ordem(self):
        with tempfile.TemporaryDirectory() as temporario:
            pasta = Path(temporario)
            meta = {"vermagic": "7.0.0-43-generic SMP ", "build_id_hex": hashlib.sha1(b"vmlinux").hexdigest()}
            (pasta / "kernel-meta.json").write_text(json.dumps(meta), encoding="utf-8")
            for nome, mod_nome in (("principal", "ext4"), ("pacotes/nvidia", "nvidia"), ("pacotes/zfs", "zfs")):
                destino = pasta / nome
                destino.mkdir(parents=True)
                (destino / f"{mod_nome}.ko").write_bytes(montar_modulo_elf(mod_nome))
                (destino / "nota.txt").write_text("ignorada", encoding="utf-8")

            vermagic, build_id, principal, cargas = benchmark.carregar_corpus(pasta, ["zfs", "nvidia"])
            self.assertEqual(vermagic, b"7.0.0-43-generic SMP ")
            self.assertEqual(build_id, hashlib.sha1(b"vmlinux").digest())
            self.assertEqual(len(principal), 1)
            self.assertEqual(cargas[0][0], "reais:zfs+nvidia")
            self.assertEqual(len(cargas[0][1]), 2)
            with self.assertRaises(SystemExit):
                benchmark.carregar_corpus(pasta, ["desconhecido"])

    def test_preparacao_pareada_usa_mesmo_id_kernel_e_politica_ampo_v2(self):
        with tempfile.TemporaryDirectory() as temporario:
            pasta = Path(temporario)
            casos = pasta / "principal.bin"
            raiz_obj, raiz_bytes, _, _ = benchmark.montar_principal([montar_modulo_elf("ext4")], casos)
            kernel = calcular_id_kernel(b"7.0.0-43-generic SMP ", hashlib.sha1(b"b").digest(),
                                        raiz_obj.levels, raiz_obj.hash)
            arquivos = (
                [montar_modulo_elf("spl"), montar_modulo_elf("zfs")],
                [montar_modulo_elf(n) for n in ("nvidia", "nvidia_drm", "nvidia_modeset", "nvidia_peermem", "nvidia_uvm")],
            )
            arvores = list(benchmark.arvores_complementares("padrao", arquivos))
            assinador = conjuntos.SoTamanho(44)
            preparados = list(benchmark.preparar(pasta, "padrao", raiz_bytes, casos, arvores, assinador, kernel,
                                                 nomes_principais=("ext4",)))
            merkle, assinado = [caminho for _, caminho, _ in preparados]
            metadados = "ml-dsa-44"
            for nome in ("politica.bin", "revogacao.bin"):
                self.assertEqual((merkle / metadados / nome).read_bytes(),
                                 (assinado / metadados / nome).read_bytes())
            self.assertEqual((merkle / metadados / "politica.bin").read_bytes()[:5], b"AMPO\x02")
            for raiz_complementar in (1, 2):
                manifesto = (merkle / metadados / f"manifesto-{raiz_complementar}.bin").read_bytes()
                self.assertEqual(manifesto[29:61], kernel)
            self.assertEqual((assinado / "kernel.bin").read_bytes(), kernel)
            self.assertIn(struct.pack(">4sBIIQQ32s", b"AMMS", 1, 1, 1, 1, conjuntos.EXPIRA_MANIFESTO, kernel),
                          (assinado / "casos.bin").read_bytes())
            # Pacote 1 (2 módulos): 106+2420+2*36 = 2598; Pacote 2 (5 módulos): 106+2420+5*100 = 3026 -> 5624.
            # Assinado (7 módulos): 7*(145+2420) = 17955.
            self.assertEqual([total for _, _, total in preparados], [5624, 17955])


if __name__ == "__main__":
    unittest.main()
