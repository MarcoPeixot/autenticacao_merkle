"""Testes de ``tools/levantamento_ubuntu.py`` com linhas no formato do ``Contents`` do Ubuntu."""

import unittest

from tools.levantamento_ubuntu import abis_por_ano, contar_modulos, de_terceiros

K = "7.0.0-43-generic"
LINHAS = [
    f"usr/lib/modules/{K}/kernel/fs/ext4/ext4.ko.zst      kernel/linux-modules-{K}",
    f"usr/lib/modules/{K}/kernel/fs/zfs/spl.ko.zst        kernel/linux-modules-{K}",
    f"lib/modules/{K}/kernel/nvidia-580-open/nvidia.ko    restricted/kernel/linux-modules-nvidia-580-open-{K},restricted/kernel/linux-objects-nvidia-580-open-{K}",
    f"lib/modules/{K}/kernel/nvidia-580-open/nvidia-drm.ko restricted/kernel/linux-modules-nvidia-580-open-{K},restricted/kernel/linux-objects-nvidia-580-open-{K}",
    f"lib/modules/{K}/kernel/zfs/zfs.ko                   kernel/linux-main-modules-zfs-{K},kernel/linux-main-modules-zfs-unsigned-{K}",
    f"lib/modules/{K}/kernel/zfs/README                   kernel/linux-main-modules-zfs-{K}",
    "lib/modules/7.0.0-1002-gke/kernel/zfs/zfs.ko        kernel/linux-main-modules-zfs-7.0.0-1002-gke",
    "boot/System.map-7.0.0-43-generic                     kernel/linux-modules-7.0.0-43-generic",
]


class Levantamento(unittest.TestCase):
    def test_conta_so_modulos_do_kernel_pedido_e_por_pacote(self):
        contagem = contar_modulos(LINHAS, K)
        self.assertEqual(contagem[f"linux-modules-{K}"], ("main", 2))
        self.assertEqual(contagem[f"linux-modules-nvidia-580-open-{K}"], ("restricted", 2))
        self.assertEqual(contagem[f"linux-objects-nvidia-580-open-{K}"], ("restricted", 2))
        self.assertEqual(contagem[f"linux-main-modules-zfs-{K}"], ("main", 1))
        self.assertNotIn("linux-main-modules-zfs-7.0.0-1002-gke", contagem)

    def test_terceiros_sem_arvore_principal_nao_assinados_e_objetos(self):
        self.assertTrue(de_terceiros(f"linux-modules-nvidia-580-open-{K}", K))
        self.assertTrue(de_terceiros(f"linux-main-modules-zfs-{K}", K))
        self.assertFalse(de_terceiros(f"linux-modules-{K}", K))
        self.assertFalse(de_terceiros(f"linux-main-modules-zfs-unsigned-{K}", K))
        self.assertFalse(de_terceiros(f"linux-objects-nvidia-580-open-{K}", K))

    def test_abis_contam_a_primeira_publicacao_nos_pockets_estaveis(self):
        publicacoes = [
            {"source_package_version": "6.8.0-52.53", "pocket": "Updates", "date_published": "2025-01-27T10:00:00"},
            {"source_package_version": "6.8.0-52.53", "pocket": "Security", "date_published": "2025-01-28T10:00:00"},
            {"source_package_version": "6.8.0-90.91", "pocket": "Updates", "date_published": "2025-12-11T10:00:00"},
            {"source_package_version": "6.8.0-94.96", "pocket": "Proposed", "date_published": "2025-12-30T10:00:00"},
            {"source_package_version": "6.8.0-94.96", "pocket": "Updates", "date_published": "2026-01-29T10:00:00"},
            {"source_package_version": "6.8.0-95.97", "pocket": "Updates", "date_published": None},
        ]
        anos = abis_por_ano(publicacoes)
        self.assertEqual(anos["2025"], {"6.8.0-52": "2025-01-27", "6.8.0-90": "2025-12-11"})
        self.assertEqual(anos["2026"], {"6.8.0-94": "2026-01-29"})


if __name__ == "__main__":
    unittest.main()
