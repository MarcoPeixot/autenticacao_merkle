import hashlib
import struct
import tempfile
import unittest
from pathlib import Path

from tools import benchmark_s3, conjuntos


class BenchmarkS3(unittest.TestCase):
    def test_carga_mista_usa_modulos_distintos(self):
        carga = tuple(benchmark_s3.pacotes_sinteticos((2, 5, 1)))
        self.assertEqual(tuple(map(len, carga)), (2, 5, 1))
        self.assertEqual(len({modulo for pacote in carga for modulo in pacote}), 8)
        self.assertEqual(tuple(benchmark_s3.pacotes_sinteticos((2, 5, 1))), carga)

    def test_corpus_vincula_imagem_e_preserva_ordem_dos_pacotes(self):
        with tempfile.TemporaryDirectory() as temporario:
            pasta = Path(temporario)
            (pasta / "vmlinuz").write_bytes(b"imagem")
            for nome in ("principal", "pacotes/nvidia", "pacotes/zfs"):
                destino = pasta / nome
                destino.mkdir(parents=True)
                (destino / "modulo.ko").write_bytes(nome.encode())
                (destino / "nota.txt").write_text("ignorada", encoding="utf-8")

            kernel, principal, cargas = benchmark_s3.carregar_corpus(pasta, ["zfs", "nvidia"])
            self.assertEqual(kernel, hashlib.sha256(b"imagem").digest())
            self.assertEqual(principal, [b"principal"])
            self.assertEqual(cargas, [("reais:zfs+nvidia", ([b"pacotes/zfs"], [b"pacotes/nvidia"]))])
            with self.assertRaises(SystemExit):
                benchmark_s3.carregar_corpus(pasta, ["desconhecido"])

    def test_autenticacao_mesmo_kernel_e_mesma_politica(self):
        with tempfile.TemporaryDirectory() as temporario:
            pasta = Path(temporario)
            kernel = hashlib.sha256(b"outra imagem").digest()
            casos = pasta / "principal.bin"
            raiz, _, _ = benchmark_s3.montar_principal([b"principal"], casos)
            arquivos = ([b"z1", b"z2"], [b"n1", b"n2", b"n3", b"n4", b"n5"])
            arvores = list(benchmark_s3.arvores_complementares("padrao", arquivos))
            assinador = conjuntos.SoTamanho(44)
            preparados = list(benchmark_s3.preparar(pasta, "padrao", raiz, casos, arvores, assinador, kernel))
            merkle, assinado = [caminho for _, caminho, _ in preparados]
            metadados = "ml-dsa-44"
            for nome in ("politica.bin", "revogacao.bin"):
                self.assertEqual((merkle / metadados / nome).read_bytes(),
                                 (assinado / metadados / nome).read_bytes())
            for raiz_complementar in (1, 2):
                manifesto = (merkle / metadados / f"manifesto-{raiz_complementar}.bin").read_bytes()
                self.assertEqual(manifesto[21:53], kernel)
            self.assertEqual((assinado / "kernel.bin").read_bytes(), kernel)
            self.assertIn(struct.pack(">4sBIIQ32s", b"AMMS", 1, 1, 1, 1, kernel),
                          (assinado / "casos.bin").read_bytes())
            self.assertEqual([total for _, _, total in preparados], [5608, 17899])
