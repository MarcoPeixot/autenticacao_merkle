"""Testes de integração do verificador em C (`verifier/mrauth.c`, `formatos.c`, `elf.c`).

Exercita todas as regras R2 a R8, os três conjuntos ML-DSA, as duas compilações
(padrão e com endereços), o registro antecipado (`registrar`), a expiração
anti-congelamento e o relógio monotônico, o parsing ELF e o ataque de
sombreamento (`ext4` publicado pela autoridade da NVIDIA), todos os 6 bits da
máscara de admissão pré-carga, a contagem real de chamadas ML-DSA e a
equivalência pareada com a linha de base por módulo.
"""

import hashlib
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ref.elf_modulo import ler_metadados_elf, montar_modulo_elf
from ref.merkle import MerkleTree
from ref.varias_raizes import (
    ADM_CARGA_LOCKDOWN,
    ADM_CARGA_NORMAL,
    ADM_CARGA_POS_BOOT,
    ADM_LIVEPATCH,
    ADM_MODULO_PROPRIETARIO,
    ADM_SUBSTITUIR_PRINCIPAL,
    CTX_LOCKDOWN,
    CTX_POS_BOOT,
    calcular_id_kernel,
    VALIDADE_MAXIMA_PADRAO,
    codificar_lista_nomes,
    codificar_lista_padroes,
)
from tools.conjuntos import corpo_declaracao_modulo

CHAVE_BYTES = {44: 1312, 65: 1952, 87: 2592}
VERMAGIC = b"7.0.0-43-generic SMP preempt mod_unload modversions "
BUILD_ID = hashlib.sha1(b"vmlinux build-id teste").digest()
RAIZ_PRINCIPAL = hashlib.sha256(b"raiz principal do teste").digest()
KERNEL = calcular_id_kernel(VERMAGIC, BUILD_ID, 13, RAIZ_PRINCIPAL)
OUTRO_KERNEL = calcular_id_kernel(b"6.12.0-generic SMP ", BUILD_ID, 13, RAIZ_PRINCIPAL)

COMPONENTE = 42
NOMES_NVIDIA = ("nvidia", "nvidia_drm", "nvidia_modeset", "nvidia_peermem", "nvidia_uvm")
PADROES_NVIDIA = ("nvidia_modeset", "pci:v000010DE*")
NOMES_PRINCIPAIS = ("ext4", "nvme", "xfs")
MODULOS = tuple(
    montar_modulo_elf(nome, licenca="Dual MIT/GPL", payload=f"payload-{nome}".encode())
    for nome in NOMES_NVIDIA
)
AGORA = 1_765_000_000
EXPIRA_MANIFESTO = AGORA + 30 * 86400
EXPIRA_REVOGACAO = AGORA + 7 * 86400


def executar(*args):
    return subprocess.check_output(args)


def montar_prova(arvore, componente, geracao, formato, modulos=MODULOS, posicao=None):
    """Raiz, profundidade e prova de um módulo. A profundidade é pelo menos 1."""
    def folha(posicao, modulo):
        prefixo = struct.pack(">BIIIQ", 3, arvore, posicao, componente, geracao)
        return hashlib.sha256(prefixo + modulo).digest()

    if posicao is None:
        posicao = len(modulos) - 1
    if formato == 1:
        referencia = MerkleTree(modulos, leaf_hash=folha)
        return referencia.root.hash, referencia.root.levels, referencia.proof(posicao)

    irmaos = [struct.pack(">I", posicao)]
    nos = [folha(i, modulo) for i, modulo in enumerate(modulos)]
    nivel = 0
    while nivel == 0 or len(nos) > 1:
        if len(nos) % 2:
            nos.append(nos[-1])
        irmaos.append(nos[posicao ^ 1])
        nos = [
            hashlib.sha256(struct.pack(">BIBI", 4, arvore, nivel, i // 2) + nos[i] + nos[i + 1]).digest()
            for i in range(0, len(nos), 2)
        ]
        nivel += 1
        posicao >>= 1
    return nos[0], nivel, b"".join(irmaos)


class Cenario:
    def __init__(self, pasta, verificador, formato, conjunto):
        self.pasta = pasta
        self.verificador = verificador
        self.formato = formato
        self.conjunto = conjunto
        self.estado = pasta / "estado"
        self.casos = 0
        self.chaves = {}
        self.publicas = {}
        for autoridade in (0, 1, 2):
            chave = pasta / f"chave{autoridade}.pem"
            executar("openssl", "genpkey", "-algorithm", f"ML-DSA-{conjunto}", "-out", chave)
            der = executar("openssl", "pkey", "-in", chave, "-pubout", "-outform", "DER")
            self.publicas[autoridade] = der[-CHAVE_BYTES[conjunto]:]
            self.chaves[autoridade] = chave

        self.politica = self.arquivo("politica", self.montar_politica({1: (7, 5), 2: (3,)}))

    def montar_politica(self, arvores, permissoes=ADM_CARGA_NORMAL | ADM_CARGA_LOCKDOWN,
                        nomes=NOMES_NVIDIA, principais=NOMES_PRINCIPAIS, padroes=PADROES_NVIDIA):
        """AMPO v3: autoridade -> árvores autorizadas com COMPONENTE, máscara, lista de nomes e padrões de alias."""
        politica = bytearray(b"AMPO\x03" + bytes([self.conjunto]) + self.publicas[0] + struct.pack(">Q", VALIDADE_MAXIMA_PADRAO))
        politica += codificar_lista_nomes(principais)
        politica += struct.pack(">I", len(arvores))
        for autoridade in sorted(arvores):
            autorizadas = sorted(arvores[autoridade])
            politica += struct.pack(">I", autoridade) + self.publicas[autoridade] + struct.pack(">I", len(autorizadas))
            for arvore in autorizadas:
                politica += struct.pack(">IIQ", arvore, COMPONENTE, permissoes) + codificar_lista_nomes(nomes) + (
                    padroes if isinstance(padroes, bytes) else codificar_lista_padroes(padroes))
        return bytes(politica)

    def arquivo(self, nome, dados):
        caminho = self.pasta / nome
        caminho.write_bytes(dados)
        return caminho

    def assinar(self, corpo, autoridade):
        entrada = self.arquivo("corpo", corpo)
        return corpo + executar(
            "openssl", "pkeyutl", "-sign", "-rawin", "-inkey", self.chaves[autoridade], "-in", entrada
        )

    def tabela(self, versao, geracoes=(), autoridade=0, expira_em=EXPIRA_REVOGACAO):
        corpo = struct.pack(">4sBQQI", b"AMRV", 1, versao, expira_em, len(geracoes))
        corpo += b"".join(struct.pack(">IQ", componente, minimo) for componente, minimo in geracoes)
        return self.assinar(corpo, autoridade)

    def manifesto(self, *, arvore=7, autoridade=1, versao=1, expira_em=EXPIRA_MANIFESTO,
                  componente=COMPONENTE, geracao=2, permissoes=ADM_CARGA_NORMAL,
                  folhas=None, ajustar_niveis=0, formato=None, modulos=MODULOS, kernel=KERNEL):
        raiz, niveis, prova = montar_prova(arvore, componente, geracao, self.formato, modulos)
        corpo = struct.pack(
            ">4sBIIQQ32sIB32sQ", b"AMMF", formato or self.formato, arvore, autoridade, versao, expira_em,
            kernel, len(modulos) if folhas is None else folhas, niveis + ajustar_niveis, raiz, permissoes,
        )
        manifesto = self.assinar(corpo, autoridade if autoridade in self.chaves else 1)
        return manifesto, prova, raiz

    def modulo(self, nome, modulo, arquivo=None):
        """Grava o módulo com o nome do ELF, como no disco (o verificador confere o nome do arquivo)."""
        if arquivo is None:
            elf = ler_metadados_elf(modulo)
            arquivo = (elf.nome if elf else "modulo") + ".ko"
        pasta = self.pasta / "modulos" / nome
        pasta.mkdir(parents=True, exist_ok=True)
        caminho = pasta / arquivo
        caminho.write_bytes(modulo)
        return caminho

    def argumentos(self, nome, manifesto, prova, *, modulo=MODULOS[-1], componente=COMPONENTE,
                   geracao=2, kernel=KERNEL, politica=None, agora=AGORA, contexto=0, arquivo=None):
        return (
            "complementar", politica or self.politica, self.estado, kernel.hex(),
            self.arquivo(nome + ".manifesto", manifesto), str(componente), str(geracao),
            self.modulo(nome, modulo, arquivo), self.arquivo(nome + ".prova", prova),
            str(agora), str(contexto),
        )

    def conferir(self, nome, motivos, args, raiz=None, autoridade=1, assinaturas=None):
        if isinstance(motivos, str):
            motivos = (motivos,)
        identificacao = "- -" if raiz is None else f"{raiz.hex() or '-'} {autoridade}"
        esperado = [f"{motivo} {identificacao}" for motivo in motivos]
        resultado = subprocess.run((self.verificador, *args), capture_output=True, text=True)
        linha = resultado.stdout.strip()
        status = 0 if linha.startswith("OK ") else 1
        if linha not in esperado or resultado.returncode != status:
            raise AssertionError(f"{nome}: esperado {esperado}, veio {linha} (saída {resultado.returncode})")
        if assinaturas is not None and resultado.stderr.splitlines() != ["ML-DSA"] * assinaturas:
            raise AssertionError(
                f"{nome}: esperadas {assinaturas} verificações ML-DSA, veio {resultado.stderr!r}"
            )
        if assinaturas is None and resultado.stderr:
            raise AssertionError(f"{nome}: saída de erro inesperada {resultado.stderr!r}")
        self.casos += 1

    def verificar(self, nome, motivo, manifesto, prova, raiz=None, autoridade=1, *, assinaturas=None, **campos):
        argumentos = self.argumentos(nome, manifesto, prova, **campos)
        self.conferir(nome, motivo, argumentos, raiz, autoridade, assinaturas)

    def registrar(self, nome, motivo, manifesto, raiz=None, autoridade=1, *,
                  kernel=KERNEL, politica=None, agora=AGORA, assinaturas=None):
        args = (
            "registrar", politica or self.politica, self.estado, kernel.hex(),
            self.arquivo(nome + ".manifesto", manifesto), str(agora),
        )
        self.conferir(nome, motivo, args, raiz, autoridade, assinaturas)

    def gerir(self, comando, nome, motivo, tabela, *, agora=AGORA, assinaturas=None):
        argumentos = comando, self.politica, self.estado, self.arquivo(nome, tabela), str(agora)
        self.conferir(nome, motivo, argumentos, assinaturas=assinaturas)


def testar(executavel, formato, conjunto, pasta, completo):
    caso = Cenario(pasta, executavel, formato, conjunto)
    inicial = caso.tabela(1)
    caso.gerir("iniciar", "assinante errado", "ASSINATURA_INVALIDA", caso.tabela(1, autoridade=1))
    caso.gerir("iniciar", "tabela inicial expirada", "REVOGACAO_EXPIRADA", caso.tabela(1, expira_em=AGORA - 1))
    caso.gerir("iniciar", "provisionar", "OK", inicial)
    caso.gerir("iniciar", "preservar estado", "ESTADO_EXISTENTE", inicial)

    manifesto, prova, raiz = caso.manifesto()
    caso.verificar("aceite", "OK", manifesto, prova, raiz)
    manifesto_v2, _, _ = caso.manifesto(versao=2)
    caso.verificar("atualizar", "OK", manifesto_v2, prova, raiz)
    caso.verificar("versao antiga", "ROLLBACK", manifesto, prova, raiz)
    if not completo:
        return caso.casos

    # --- R2: assinatura, autoridade, unicidade da árvore e kernel (AMKI) ---
    caso.verificar("assinatura alterada", "ASSINATURA_INVALIDA",
                   manifesto_v2[:-1] + bytes([manifesto_v2[-1] ^ 1]), prova)
    caso.verificar("assinatura truncada", "FORMATO_INVALIDO", manifesto_v2[:-1], prova)
    caso.verificar("kernel", "KERNEL_INCOMPATIVEL", manifesto_v2, prova, kernel=OUTRO_KERNEL)
    desconhecido, _, _ = caso.manifesto(versao=2, autoridade=3)
    caso.verificar("autoridade desconhecida", "AUTORIDADE_NAO_AUTORIZADA", desconhecido, prova)
    fora_da_politica, _, _ = caso.manifesto(versao=2, autoridade=2)
    caso.verificar("autoridade fora da arvore", "AUTORIDADE_NAO_AUTORIZADA", fora_da_politica, prova)
    sem_dono, prova_sem_dono, _ = caso.manifesto(arvore=9)
    caso.verificar("arvore fora da politica", "AUTORIDADE_NAO_AUTORIZADA", sem_dono, prova_sem_dono)
    ambigua = caso.arquivo("politica ambigua", caso.montar_politica({1: (7,), 2: (3, 7)}))
    caso.verificar("arvore com duas autoridades", "AUTORIDADE_NAO_AUTORIZADA", manifesto_v2, prova, politica=ambigua)
    outro_formato, _, _ = caso.manifesto(versao=2, formato=3 - formato)
    caso.verificar("formato de manifesto", "FORMATO_INVALIDO", outro_formato, prova)
    principal, prova_principal, _ = caso.manifesto(arvore=0)
    caso.verificar("manifesto da arvore principal", "FORMATO_INVALIDO", principal, prova_principal)
    politica_incompleta = caso.arquivo("politica incompleta", b"AMPO\x03" + bytes([conjunto]) + bytes(4))
    caso.verificar("politica incompleta", "FORMATO_INVALIDO", manifesto_v2, prova, politica=politica_incompleta)
    # Padrões de alias que a política não pode ter: sem prefixo, com curinga fora do fim, com hífen, fora de ordem.
    def lista_bruta(*padroes):
        return struct.pack(">I", len(padroes)) + b"".join(bytes([len(x)]) + x for x in padroes)

    for nome, padroes in (
        ("padrao so com curinga", (b"*",)), ("padrao vazio", (b"",)), ("padrao com ?", (b"a?",)),
        ("padrao com [", (b"a[b]",)), ("padrao com ]", (b"a]",)), ("padrao com contrabarra", (b"a\\b",)),
        ("padrao com hifen", (b"nvidia-modeset",)), ("padrao com dois curingas", (b"a**",)),
        ("padrao com curinga no meio", (b"a*b",)), ("padroes fora de ordem", (b"b*", b"a*")),
        ("padroes repetidos", (b"a*", b"a*")),
    ):
        invalida = caso.arquivo("politica " + nome, caso.montar_politica({1: (7, 5), 2: (3,)}, padroes=lista_bruta(*padroes)))
        caso.verificar("politica com " + nome, "FORMATO_INVALIDO", manifesto_v2, prova, politica=invalida)

    # --- R3: frescor temporal, relógio monotônico e versão ---
    caso.verificar("relogio regressivo", "RELOGIO_REGRESSIVO", manifesto_v2, prova, raiz, agora=AGORA - 1)
    caso.verificar("tabela de revogacao expirada", "REVOGACAO_EXPIRADA", manifesto_v2, prova, raiz,
                   agora=EXPIRA_REVOGACAO + 1)
    expirado, _, _ = caso.manifesto(versao=3, expira_em=AGORA - 1)
    caso.verificar("manifesto expirado", "MANIFESTO_EXPIRADO", expirado, prova, raiz)
    mesma_versao, _, _ = caso.manifesto(versao=2, permissoes=ADM_CARGA_NORMAL | ADM_CARGA_LOCKDOWN)
    caso.verificar("mesma versao com outro manifesto", "ROLLBACK", mesma_versao, prova, raiz)
    reassinado, _, _ = caso.manifesto(versao=2)
    caso.verificar("mesma versao reassinada", "OK", reassinado, prova, raiz)

    # --- R4 e R5: estrutura da árvore e caminho de Merkle ---
    caso.verificar("prova curta", "ENOPKG", manifesto_v2, prova[:-1], raiz)
    caso.verificar("posicao", "POSICAO_INVALIDA", manifesto_v2, struct.pack(">I", len(MODULOS)) + prova[4:], raiz)
    invalido, _, _ = caso.manifesto(versao=3, ajustar_niveis=1)
    caso.verificar("niveis", "FORMATO_INVALIDO", invalido, prova, raiz)
    vazio, _, _ = caso.manifesto(versao=3, folhas=0)
    caso.verificar("arvore complementar vazia", "FORMATO_INVALIDO", vazio, prova, raiz)
    modulo_alt = montar_modulo_elf("nvidia_uvm", licenca="Dual MIT/GPL", payload=b"adulterado")
    caso.verificar("modulo alterado", "ENOKEY", manifesto_v2, prova, raiz, modulo=modulo_alt)
    caso.verificar("geracao divergente", "ENOKEY", manifesto_v2, prova, raiz, geracao=3)

    outro, prova_outra, raiz_outra = caso.manifesto(arvore=3, autoridade=2)
    caso.verificar("prova de outra arvore", "ENOKEY", outro, prova, raiz_outra, 2)
    caso.verificar("versao por arvore", "OK", outro, prova_outra, raiz_outra, 2)
    manifesto_v3, _, _ = caso.manifesto(versao=3)
    caso.verificar("recusa preserva versao", "ENOKEY", manifesto_v3, prova, raiz, modulo=modulo_alt)
    caso.verificar("versao anterior preservada", "OK", manifesto_v2, prova, raiz)

    # --- R7: metadados ELF, vínculo componente->nome (ataque do ext4) e máscara de admissão ---
    caso.verificar("permissao", "PERMISSAO_NEGADA",
                   caso.manifesto(versao=3, permissoes=ADM_CARGA_NORMAL | ADM_CARGA_POS_BOOT)[0], prova, raiz)
    caso.verificar("bit reservado no manifesto", "FORMATO_INVALIDO",
                   caso.manifesto(versao=3, permissoes=0x40)[0], prova)
    caso.verificar("contexto invalido", "FORMATO_INVALIDO", manifesto_v2, prova, contexto=4)
    outro_comp, prova_comp, raiz_comp = caso.manifesto(versao=3, componente=0)
    caso.verificar("componente", "COMPONENTE_NAO_AUTORIZADO", outro_comp, prova_comp, raiz_comp, componente=0)

    # Ataque real pedido pelo orientador: autoridade da NVIDIA publica módulo ELF chamado ext4
    # (sombreamento da árvore principal) e também módulo fora do escopo que não está na árvore principal (zfs).
    mod_zfs_intruso = montar_modulo_elf("zfs", licenca="GPL", payload=b"zfs publicado pela nvidia")
    man_zfs_intruso, prova_zfs_intruso, raiz_zfs_intruso = caso.manifesto(versao=3, modulos=(mod_zfs_intruso,))
    caso.verificar("modulo fora do escopo na arvore nvidia", "NOME_MODULO_NAO_AUTORIZADO",
                   man_zfs_intruso, prova_zfs_intruso, raiz_zfs_intruso, modulo=mod_zfs_intruso)

    mod_ext4 = montar_modulo_elf("ext4", licenca="GPL", payload=b"ext4 malicioso da nvidia")
    man_ext4, prova_ext4, raiz_ext4 = caso.manifesto(versao=3, modulos=(mod_ext4,))
    caso.verificar("ext4 na arvore nvidia", "NOME_MODULO_NAO_AUTORIZADO", man_ext4, prova_ext4, raiz_ext4, modulo=mod_ext4)

    # ELF forjado: .modinfo diz nvidia, mas .gnu.linkonce.this_module diz ext4!
    mod_spoof = montar_modulo_elf("nvidia", nome_this_module="ext4", licenca="GPL")
    man_spoof, prova_spoof, raiz_spoof = caso.manifesto(versao=3, modulos=(mod_spoof,))
    caso.verificar("nome divergente em this_module", "FORMATO_INVALIDO", man_spoof, prova_spoof, raiz_spoof, modulo=mod_spoof)

    # ELF com name= duplicado em .modinfo e módulo não-ELF.
    mod_dup = montar_modulo_elf("nvidia", duplicar_nome=True, licenca="GPL")
    man_dup, prova_dup, raiz_dup = caso.manifesto(versao=3, modulos=(mod_dup,))
    caso.verificar("name duplicado em modinfo", "FORMATO_INVALIDO", man_dup, prova_dup, raiz_dup, modulo=mod_dup)
    man_raw, prova_raw, raiz_raw = caso.manifesto(versao=3, modulos=(b"nao sou elf",))
    caso.verificar("modulo sem cabecalho elf", "FORMATO_INVALIDO", man_raw, prova_raw, raiz_raw, modulo=b"nao sou elf")

    # Mesmo se uma política listar ext4 no componente, exige ADM_SUBSTITUIR_PRINCIPAL (0x10).
    pol_ext4_sem_override = caso.arquivo(
        "pol_ext4_sem_override",
        caso.montar_politica({1: (7, 5), 2: (3,)}, permissoes=ADM_CARGA_NORMAL, nomes=("ext4", *NOMES_NVIDIA)),
    )
    caso.verificar("sombrear principal sem permissao", "PERMISSAO_NEGADA", man_ext4, prova_ext4, raiz_ext4,
                   modulo=mod_ext4, politica=pol_ext4_sem_override)
    pol_ext4_com_override = caso.arquivo(
        "pol_ext4_com_override",
        caso.montar_politica({1: (7, 5), 2: (3,)}, permissoes=ADM_CARGA_NORMAL | ADM_SUBSTITUIR_PRINCIPAL,
                             nomes=("ext4", *NOMES_NVIDIA)),
    )
    man_ext4_ok, _, raiz_ext4_ok = caso.manifesto(
        versao=3, modulos=(mod_ext4,), permissoes=ADM_CARGA_NORMAL | ADM_SUBSTITUIR_PRINCIPAL,
    )
    caso.verificar("sombrear principal autorizado", "OK", man_ext4_ok, prova_ext4, raiz_ext4_ok,
                   modulo=mod_ext4, politica=pol_ext4_com_override)

    # Gates de contexto (lockdown, pós-boot) e metadados ELF (proprietário, livepatch).
    man_v4_normal, _, raiz_v4_normal = caso.manifesto(versao=4, permissoes=ADM_CARGA_NORMAL)
    caso.verificar("lockdown negado", "PERMISSAO_NEGADA", man_v4_normal, prova, raiz_v4_normal, contexto=CTX_LOCKDOWN)
    caso.verificar("pos boot negado", "PERMISSAO_NEGADA", man_v4_normal, prova, raiz_v4_normal, contexto=CTX_POS_BOOT)
    man_lock, _, raiz_lock = caso.manifesto(versao=4, permissoes=ADM_CARGA_NORMAL | ADM_CARGA_LOCKDOWN)
    caso.verificar("lockdown autorizado", "OK", man_lock, prova, raiz_lock, contexto=CTX_LOCKDOWN)

    mod_prop = montar_modulo_elf("nvidia", licenca="Proprietary")
    man_prop_sem, prova_prop, raiz_prop = caso.manifesto(versao=5, modulos=(mod_prop,), permissoes=ADM_CARGA_NORMAL)
    caso.verificar("proprietario negado", "PERMISSAO_NEGADA", man_prop_sem, prova_prop, raiz_prop, modulo=mod_prop)
    pol_completa = caso.arquivo(
        "pol_completa",
        caso.montar_politica(
            {1: (7, 5), 2: (3,)},
            permissoes=ADM_CARGA_NORMAL | ADM_CARGA_LOCKDOWN | ADM_CARGA_POS_BOOT
            | ADM_MODULO_PROPRIETARIO | ADM_SUBSTITUIR_PRINCIPAL | ADM_LIVEPATCH,
        ),
    )
    man_prop_ok, _, raiz_prop_ok = caso.manifesto(
        versao=5, modulos=(mod_prop,), permissoes=ADM_CARGA_NORMAL | ADM_CARGA_POS_BOOT | ADM_MODULO_PROPRIETARIO,
    )
    caso.verificar("proprietario e pos boot autorizados", "OK", man_prop_ok, prova_prop, raiz_prop_ok,
                   modulo=mod_prop, politica=pol_completa, contexto=CTX_POS_BOOT)

    mod_lp = montar_modulo_elf("nvidia", licenca="GPL", livepatch=True)
    man_lp_sem, prova_lp, raiz_lp = caso.manifesto(versao=6, modulos=(mod_lp,), permissoes=ADM_CARGA_NORMAL)
    caso.verificar("livepatch negado", "PERMISSAO_NEGADA", man_lp_sem, prova_lp, raiz_lp,
                   modulo=mod_lp, politica=pol_completa)
    man_lp_ok, _, raiz_lp_ok = caso.manifesto(
        versao=6, modulos=(mod_lp,), permissoes=ADM_CARGA_NORMAL | ADM_LIVEPATCH,
    )
    caso.verificar("livepatch autorizado", "OK", man_lp_ok, prova_lp, raiz_lp_ok,
                   modulo=mod_lp, politica=pol_completa)

    # Revisão do PR #8: o verificador lê o módulo como o kernel e o kmod.
    for nome, motivo, modulo in (
        ("livepatch com qualquer valor", "PERMISSAO_NEGADA",
         montar_modulo_elf("nvidia", licenca="GPL", extra_modinfo=("livepatch=N",))),
        ("modinfo sem nul final", "FORMATO_INVALIDO", montar_modulo_elf("nvidia", licenca="GPL", sem_nul_final=True)),
        ("modinfo duplicada", "FORMATO_INVALIDO", montar_modulo_elf("nvidia", licenca="GPL", duplicar_modinfo=True)),
        ("modulo sem licenca e proprietario", "PERMISSAO_NEGADA", montar_modulo_elf("nvidia", licenca=None)),
        # Feedback da S4: alias= entra em modules.alias, que o modprobe consulta antes de modules.builtin.
        ("alias com o nome de um modulo do kernel", "ALIAS_NAO_AUTORIZADO",
         montar_modulo_elf("nvidia", licenca="GPL", extra_modinfo=("alias=ext4",))),
        ("alias que estende um padrao exato", "ALIAS_NAO_AUTORIZADO",
         montar_modulo_elf("nvidia", licenca="GPL", extra_modinfo=("alias=nvidia_modeset_extra",))),
        ("alias fs-ext4 normalizado", "ALIAS_NAO_AUTORIZADO",
         montar_modulo_elf("nvidia", licenca="GPL", extra_modinfo=("alias=fs-ext4",))),
        ("alias de hardware de outro fabricante", "ALIAS_NAO_AUTORIZADO",
         montar_modulo_elf("nvidia", licenca="GPL", extra_modinfo=("alias=pci:v00008086d*sv*sd*bc*sc*i*",))),
        ("alias com curinga antes do fabricante", "ALIAS_NAO_AUTORIZADO",
         montar_modulo_elf("nvidia", licenca="GPL", extra_modinfo=("alias=pci:v*d*sv*sd*bc*sc*i*",))),
        ("um alias bom e um ruim", "ALIAS_NAO_AUTORIZADO",
         montar_modulo_elf("nvidia", licenca="GPL",
                           extra_modinfo=("alias=pci:v000010DEd*sv*sd*bc03sc00i00*", "alias=char-major-10-229"))),
        ("alias vazio", "ALIAS_NAO_AUTORIZADO", montar_modulo_elf("nvidia", licenca="GPL", extra_modinfo=("alias=",))),
        ("alias sem igual, que o depmod le como vazio", "ALIAS_NAO_AUTORIZADO",
         montar_modulo_elf("nvidia", licenca="GPL", extra_modinfo=("alias",))),
        ("alias com quebra de linha na cauda", "ALIAS_NAO_AUTORIZADO",
         montar_modulo_elf("nvidia", licenca="GPL", extra_modinfo=("alias=pci:v000010DE\nalias fs-ext4 outro",))),
        ("alias com espaco na cauda", "ALIAS_NAO_AUTORIZADO",
         montar_modulo_elf("nvidia", licenca="GPL", extra_modinfo=("alias=pci:v000010DE x",))),
    ):
        man_rev, prova_rev, raiz_rev = caso.manifesto(versao=7, modulos=(modulo,), permissoes=ADM_CARGA_NORMAL)
        caso.verificar(nome, motivo, man_rev, prova_rev, raiz_rev, modulo=modulo, politica=pol_completa)
    man_v7, _, raiz_v7 = caso.manifesto(versao=7)
    caso.verificar("arquivo ext4.ko com nome interno nvidia", "NOME_MODULO_NAO_AUTORIZADO", man_v7, prova, raiz_v7,
                   arquivo="ext4.ko")
    caso.verificar("carga normal sem o bit", "PERMISSAO_NEGADA", caso.manifesto(versao=7, permissoes=0)[0], prova, raiz_v7)

    # ELF32 big-endian também é aceito.
    mod_be = montar_modulo_elf("nvidia-drm", licenca="Dual BSD/GPL", elf32=True, big_endian=True)
    uma_folha, prova_uma, raiz_uma = caso.manifesto(arvore=5, modulos=(mod_be,))
    caso.verificar("arvore de uma folha elf32 be", "OK", uma_folha, prova_uma, raiz_uma, modulo=mod_be)

    # --- R6: revogação e renovação temporal ---
    revogacao = caso.tabela(2, ((COMPONENTE, 3),))
    caso.gerir("revogar", "tabela de outro assinante", "ASSINATURA_INVALIDA",
               caso.tabela(2, ((COMPONENTE, 3),), autoridade=1))
    caso.gerir("revogar", "revogar com relogio regressivo", "RELOGIO_REGRESSIVO", revogacao, agora=AGORA - 1)
    caso.gerir("revogar", "revogar com tabela expirada", "REVOGACAO_EXPIRADA",
               caso.tabela(2, ((COMPONENTE, 3),), expira_em=AGORA - 1))
    caso.gerir("revogar", "revogar", "OK", revogacao)
    caso.gerir("revogar", "repetir revogacao", "OK", caso.tabela(2, ((COMPONENTE, 3),)))
    caso.gerir("revogar", "tabela antiga com os mesmos minimos", "ROLLBACK", caso.tabela(1, ((COMPONENTE, 3),)))
    caso.gerir("revogar", "tabela antiga", "ROLLBACK", inicial)
    caso.gerir("revogar", "mesma versao de tabela", "ROLLBACK", caso.tabela(2, ((COMPONENTE, 4),)))
    caso.gerir("revogar", "diminuir minimo", "REVOGACAO_REGRESSIVA", caso.tabela(3))
    man_v7_g2, _, raiz_v7_g2 = caso.manifesto(versao=7, geracao=2)
    caso.verificar("geracao revogada", "REVOGADO", man_v7_g2, prova, raiz_v7_g2)
    recente, prova_recente, raiz_recente = caso.manifesto(versao=7, geracao=3)
    caso.verificar("geracao permitida", "OK", recente, prova_recente, raiz_recente, geracao=3)

    # Renovação da tabela de revogação após a janela inicial mantém a árvore operacional.
    t_futuro = EXPIRA_REVOGACAO + 100
    caso.verificar("revogacao expirou no futuro", "REVOGACAO_EXPIRADA", recente, prova_recente, raiz_recente,
                   geracao=3, agora=t_futuro)
    renovada = caso.tabela(3, ((COMPONENTE, 3),), expira_em=t_futuro + 7 * 86400)
    caso.gerir("revogar", "renovar tabela", "OK", renovada, agora=t_futuro)
    caso.verificar("aceito apos renovar tabela", "OK", recente, prova_recente, raiz_recente,
                   geracao=3, agora=t_futuro)

    # --- Concorrência sob trava ---
    versao8, _, _ = caso.manifesto(versao=8, geracao=3)
    versao9, _, _ = caso.manifesto(versao=9, geracao=3)
    args8 = caso.argumentos("simultaneo8", versao8, prova_recente, geracao=3, agora=t_futuro)
    args9 = caso.argumentos("simultaneo9", versao9, prova_recente, geracao=3, agora=t_futuro)
    with ThreadPoolExecutor(max_workers=2) as processos:
        baixa = processos.submit(caso.conferir, "versao 8 concorrente", ("OK", "ROLLBACK"), args8, raiz_recente)
        alta = processos.submit(caso.conferir, "versao 9 concorrente", "OK", args9, raiz_recente)
        baixa.result()
        alta.result()
    caso.conferir("estado depois de concorrencia", "ROLLBACK", args8, raiz_recente)
    return caso.casos


def testar_reaproveitamento_e_registro(executavel, pasta):
    caso = Cenario(pasta, executavel, 1, 44)
    inicial = caso.tabela(1)
    caso.gerir("iniciar", "provisionar para reaproveitamento", "OK", inicial, assinaturas=1)

    manifesto, prova, raiz = caso.manifesto()
    _, _, outra_prova = montar_prova(7, COMPONENTE, 2, 1, posicao=0)
    estado_inicial = caso.estado.read_bytes()
    modulo_alt = montar_modulo_elf("nvidia_uvm", licenca="Dual MIT/GPL", payload=b"alterado")
    caso.verificar("recusa não autentica pacote", "ENOKEY", manifesto, prova, raiz, modulo=modulo_alt, assinaturas=1)
    if caso.estado.read_bytes() != estado_inicial:
        raise AssertionError("um módulo rejeitado alterou o estado")
    caso.verificar("primeiro módulo do pacote", "OK", manifesto, prova, raiz, assinaturas=1)
    caso.verificar("segundo módulo do pacote", "OK", manifesto, outra_prova, raiz, modulo=MODULOS[0], assinaturas=0)
    caso.verificar("prova conferida no reaproveitamento", "ENOKEY", manifesto, prova, raiz,
                   modulo=MODULOS[0], assinaturas=0)

    alterado = manifesto[:-1] + bytes([manifesto[-1] ^ 1])
    caso.verificar("assinatura trocada com estado aquecido", "ASSINATURA_INVALIDA", alterado, prova, assinaturas=1)
    politica = caso.politica.read_bytes()
    chave_trocada = caso.arquivo("chave trocada", politica.replace(caso.publicas[1], caso.publicas[2], 1))
    caso.verificar("chave trocada com estado aquecido", "ASSINATURA_INVALIDA", manifesto, prova,
                   politica=chave_trocada, assinaturas=1)
    menos_permissoes = caso.arquivo("permissão retirada", caso.montar_politica({1: (7,)}, permissoes=0))
    caso.verificar("política local aplicada no reaproveitamento", "PERMISSAO_NEGADA", manifesto, prova, raiz,
                   politica=menos_permissoes, assinaturas=0)

    # Registro antecipado (`registrar`) na instalação da v2:
    # 1) grava versão 2 e comprovante antes de qualquer módulo carregar;
    # 2) bloqueia imediatamente a v1 como ROLLBACK;
    # 3) primeiro carregamento da v2 faz 0 chamadas ML-DSA!
    manifesto_v2, prova_v2, raiz_v2 = caso.manifesto(versao=2)
    caso.registrar("registrar v2 na instalacao", "OK", manifesto_v2, raiz_v2, assinaturas=1)
    caso.verificar("v1 bloqueada apos registrar v2", "ROLLBACK", manifesto, prova, raiz, assinaturas=1)
    caso.verificar("primeiro modulo da v2 usa comprovante do registrar", "OK",
                   manifesto_v2, prova_v2, raiz_v2, assinaturas=0)
    caso.registrar("registrar v2 expirada", "MANIFESTO_EXPIRADO",
                   caso.manifesto(versao=3, expira_em=AGORA - 1)[0], raiz_v2, assinaturas=1)

    nova_tabela = caso.tabela(2, ((COMPONENTE, 3),))
    caso.gerir("revogar", "atualizar estado aquecido", "OK", nova_tabela, assinaturas=1)
    caso.verificar("revogação aplicada no reaproveitamento", "REVOGADO", manifesto_v2, prova_v2, raiz_v2, assinaturas=0)
    return caso.casos


def testar_linha_de_base(executavel, pasta):
    caso = Cenario(pasta, executavel, 1, 44)
    caso.gerir("iniciar", "estado da linha de base", "OK", caso.tabela(1), assinaturas=1)
    publicacao = hashlib.sha256(b"publicacao 1").digest()

    def declarar(modulo, *, pacote=7, autoridade=1, versao=1, expira_em=EXPIRA_MANIFESTO,
                 permissoes=ADM_CARGA_NORMAL, componente=COMPONENTE, geracao=2,
                 id_publicacao=publicacao, kernel=KERNEL):
        corpo = corpo_declaracao_modulo(pacote, autoridade, versao, expira_em, kernel, permissoes,
                                        id_publicacao, componente, geracao, modulo)
        return caso.assinar(corpo, autoridade if autoridade in caso.chaves else 1)

    def verificar(nome, motivo, declaracao, modulo, reconhecida=True, assinaturas=1, agora=AGORA, contexto=0):
        args = ("modulo-assinado", caso.politica, caso.estado, KERNEL.hex(),
                caso.arquivo(nome + ".decl", declaracao), caso.modulo(nome, modulo),
                str(agora), str(contexto))
        caso.conferir(nome, motivo, args, b"" if reconhecida else None, assinaturas=assinaturas)

    primeiro, segundo = MODULOS[:2]
    declaracao1 = declarar(primeiro)
    declaracao2 = declarar(segundo)
    verificar("primeira assinatura por módulo", "OK", declaracao1, primeiro)
    estado_v1 = caso.estado.read_bytes()
    verificar("segunda assinatura por módulo", "OK", declaracao2, segundo)
    verificar("assinatura por módulo sempre conferida", "OK", declaracao2, segundo)
    verificar("declaração de outro módulo", "ENOKEY", declaracao1, segundo)
    verificar("outra publicação na mesma versão", "ROLLBACK",
              declarar(segundo, id_publicacao=bytes(32)), segundo)
    verificar("assinatura por módulo alterada", "ASSINATURA_INVALIDA",
              declaracao1[:-1] + bytes([declaracao1[-1] ^ 1]), primeiro, reconhecida=False)
    verificar("declaração truncada", "FORMATO_INVALIDO", declaracao1[:-1], primeiro, reconhecida=False,
              assinaturas=0)
    verificar("autoridade desconhecida na assinatura por módulo", "AUTORIDADE_NAO_AUTORIZADA",
              declarar(primeiro, autoridade=3), primeiro, reconhecida=False, assinaturas=0)
    verificar("autoridade de outro pacote", "AUTORIDADE_NAO_AUTORIZADA",
              declarar(primeiro, autoridade=2), primeiro, reconhecida=False)
    verificar("kernel da declaração incompatível", "KERNEL_INCOMPATIVEL",
              declarar(primeiro, kernel=OUTRO_KERNEL), primeiro, reconhecida=False)
    verificar("declaração expirada", "MANIFESTO_EXPIRADO",
              declarar(primeiro, versao=2, expira_em=AGORA - 1), primeiro)
    verificar("relógio regressivo na linha de base", "RELOGIO_REGRESSIVO", declaracao1, primeiro, agora=AGORA - 1)
    verificar("permissões da assinatura por módulo", "PERMISSAO_NEGADA",
              declarar(primeiro, versao=2, permissoes=ADM_CARGA_NORMAL | ADM_CARGA_POS_BOOT), primeiro)
    verificar("componente da assinatura por módulo", "COMPONENTE_NAO_AUTORIZADO",
              declarar(primeiro, versao=2, componente=0), primeiro)
    mod_ext4 = montar_modulo_elf("ext4", licenca="GPL")
    verificar("ext4 na linha de base", "NOME_MODULO_NAO_AUTORIZADO",
              declarar(mod_ext4, versao=2), mod_ext4)
    if caso.estado.read_bytes() != estado_v1:
        raise AssertionError("declarações da mesma versão ou recusadas mudaram o estado")

    verificar("versão nova na linha de base", "OK", declarar(primeiro, versao=2), primeiro)
    verificar("rollback na linha de base", "ROLLBACK", declaracao1, primeiro)
    caso.gerir("revogar", "revogação na linha de base", "OK", caso.tabela(2, ((COMPONENTE, 3),)), assinaturas=1)
    verificar("geração revogada na linha de base", "REVOGADO", declarar(primeiro, versao=2), primeiro)
    permitida = declarar(primeiro, versao=2, geracao=3)
    verificar("geração permitida na linha de base", "OK", permitida, primeiro)
    # O relógio avança mesmo quando a declaração já está registrada.
    verificar("mesma declaração mais tarde", "OK", permitida, primeiro, agora=AGORA + 100)
    verificar("relógio depois da linha de base", "RELOGIO_REGRESSIVO", permitida, primeiro, agora=AGORA + 50)
    return caso.casos


def testar_correcoes(executavel, pasta):
    """Bordas e checagens apontadas na revisão do PR #8: validade máxima, expiração, relógio e política."""
    caso = Cenario(pasta, executavel, 1, 44)
    caso.gerir("iniciar", "tabela inicial com validade excessiva", "VALIDADE_EXCESSIVA",
               caso.tabela(1, expira_em=AGORA + VALIDADE_MAXIMA_PADRAO + 1))
    caso.gerir("iniciar", "tabela inicial no limite da validade", "OK",
               caso.tabela(1, expira_em=AGORA + VALIDADE_MAXIMA_PADRAO))

    # Política: bit reservado, nomes fora de ordem e validade máxima zero.
    manifesto, prova, raiz = caso.manifesto()
    base = caso.montar_politica({1: (7,)})
    ordenada = codificar_lista_nomes(NOMES_NVIDIA)
    invertida = sorted(NOMES_NVIDIA, reverse=True)
    desordenada = struct.pack(">I", len(invertida)) + b"".join(bytes([len(n)]) + n.encode() for n in invertida)
    assert base.count(ordenada) == 1
    chave = CHAVE_BYTES[44]
    for nome, politica in (
        ("politica com bit reservado", caso.montar_politica({1: (7,)}, permissoes=ADM_CARGA_NORMAL | 0x40)),
        ("politica com nomes fora de ordem", base.replace(ordenada, desordenada)),
        ("politica com validade maxima zero", base[:6 + chave] + bytes(8) + base[6 + chave + 8:]),
    ):
        caso.verificar(nome, "FORMATO_INVALIDO", manifesto, prova, politica=caso.arquivo(nome, politica))

    # Validade máxima e expiração exatamente em `agora`.
    longo, _, _ = caso.manifesto(expira_em=AGORA + VALIDADE_MAXIMA_PADRAO + 1)
    caso.verificar("manifesto com validade excessiva", "VALIDADE_EXCESSIVA", longo, prova, raiz)
    no_limite, _, _ = caso.manifesto(expira_em=AGORA)
    caso.verificar("manifesto que expira exatamente agora", "OK", no_limite, prova, raiz)

    # O relógio avança mesmo quando o comprovante dispensa o ML-DSA.
    v2, _, _ = caso.manifesto(versao=2)
    caso.verificar("aceite da v2", "OK", v2, prova, raiz)
    caso.verificar("v2 reaproveitada mais tarde", "OK", v2, prova, raiz, agora=AGORA + 100)
    caso.verificar("relogio depois do reaproveitamento", "RELOGIO_REGRESSIVO", v2, prova, raiz, agora=AGORA + 50)
    caso.registrar("registrar a mesma v2 mais tarde", "OK", v2, raiz, agora=AGORA + 200)
    caso.verificar("relogio depois do registrar", "RELOGIO_REGRESSIVO", v2, prova, raiz, agora=AGORA + 150)
    vazio, _, _ = caso.manifesto(versao=3, folhas=0)
    caso.registrar("registrar arvore vazia", "FORMATO_INVALIDO", vazio, raiz, agora=AGORA + 200)

    instante = AGORA + 300
    caso.gerir("revogar", "revogar com validade excessiva", "VALIDADE_EXCESSIVA",
               caso.tabela(2, expira_em=instante + VALIDADE_MAXIMA_PADRAO + 1), agora=instante)
    caso.gerir("revogar", "tabela nova que expira exatamente agora", "OK",
               caso.tabela(2, expira_em=instante), agora=instante)
    caso.verificar("tabela do estado expira exatamente agora", "OK", v2, prova, raiz, agora=instante)

    so_this = montar_modulo_elf(None, nome_this_module="nvidia", licenca="GPL", payload=b"so this_module")
    man_this, prova_this, raiz_this = caso.manifesto(versao=3, modulos=(so_this,))
    caso.verificar("nome so em this_module", "OK", man_this, prova_this, raiz_this, modulo=so_this, agora=instante)
    return caso.casos


def tabela_e_versoes(arquivo):
    estado = arquivo.read_bytes()
    assert estado[:5] == b"AMES\x03"
    ultimo_tempo, tamanho = struct.unpack_from(">QI", estado, 5)
    fim_tabela = 17 + tamanho
    total, = struct.unpack_from(">I", estado, fim_tabela)
    inicio_versoes = fim_tabela + 4
    assert len(estado) == inicio_versoes + total * 76
    versoes = dict(struct.unpack_from(">IQ", estado, inicio_versoes + i * 76) for i in range(total))
    return ultimo_tempo, estado[17:fim_tabela], versoes


def testar_equivalencia(executavel, formato, conjunto, pasta):
    caso = Cenario(pasta, executavel, formato, conjunto)
    estados = tuple(pasta / f"estado-{rota}" for rota in ("merkle", "assinado"))
    inicial = caso.tabela(1)

    def gerir_ambos(comando, nome, tabela, versoes, agora=AGORA):
        for estado in estados:
            caso.estado = estado
            caso.gerir(comando, nome, "OK", tabela, agora=agora)
            assert tabela_e_versoes(estado) == (agora, tabela, versoes), nome

    def publicar(*, arvore=7, autoridade=1, versao=1, geracao=2, permissoes=ADM_CARGA_NORMAL,
                 expira_em=EXPIRA_MANIFESTO, mods=MODULOS):
        manifesto, prova, raiz = caso.manifesto(
            arvore=arvore, autoridade=autoridade, versao=versao, expira_em=expira_em,
            geracao=geracao, permissoes=permissoes, modulos=mods,
        )
        publicacao = hashlib.sha256(b"".join(hashlib.sha256(m).digest() for m in mods)).digest()
        corpo = corpo_declaracao_modulo(arvore, autoridade, versao, expira_em, KERNEL, permissoes,
                                        publicacao, COMPONENTE, geracao, mods[-1])
        return manifesto, prova, raiz, caso.assinar(corpo, autoridade), mods[-1], geracao, autoridade

    def conferir_ambos(nome, motivo, dados, versoes, *, modulo=None, kernel=KERNEL, politica=None,
                       agora=AGORA, contexto=0):
        manifesto, prova, raiz, assinatura, original, geracao, autoridade = dados
        reconhecida = motivo not in {"AUTORIDADE_NAO_AUTORIZADA", "KERNEL_INCOMPATIVEL"}
        modulo = original if modulo is None else modulo
        antes = [estado.read_bytes() for estado in estados]
        for estado, anterior in zip(estados, antes):
            caso.estado = estado
            if estado == estados[0]:
                caso.verificar(nome, motivo, manifesto, prova, raiz if reconhecida else None, autoridade,
                               modulo=modulo, geracao=geracao, kernel=kernel, politica=politica,
                               agora=agora, contexto=contexto)
            else:
                argumentos = ("modulo-assinado", politica or caso.politica, estado, kernel.hex(),
                              caso.arquivo(nome + ".decl", assinatura),
                              caso.modulo(nome, modulo), str(agora), str(contexto))
                caso.conferir(nome, motivo, argumentos, b"" if reconhecida else None, autoridade)
            if motivo != "OK" and estado.read_bytes() != anterior:
                raise AssertionError(f"{nome}: recusa alterou o estado de {estado.name}")
            assert tabela_e_versoes(estado)[2] == versoes, nome
        assert tabela_e_versoes(estados[0]) == tabela_e_versoes(estados[1]), nome

    gerir_ambos("iniciar", "provisionamento pareado", inicial, {})
    pacote7 = publicar()
    pacote3 = publicar(arvore=3, autoridade=2, mods=(montar_modulo_elf("nvidia", payload=b"outro"),))
    conferir_ambos("pacote 7 aceito", "OK", pacote7, {7: 1})
    conferir_ambos("pacote 3 aceito sem afetar o 7", "OK", pacote3, {3: 1, 7: 1})
    conferir_ambos("módulo de outro pacote", "ENOKEY", pacote7, {3: 1, 7: 1}, modulo=pacote3[4])
    conferir_ambos("autoridade fora do escopo", "AUTORIDADE_NAO_AUTORIZADA",
                   publicar(autoridade=2, versao=2), {3: 1, 7: 1})
    conferir_ambos("kernel diferente", "KERNEL_INCOMPATIVEL", pacote7, {3: 1, 7: 1}, kernel=OUTRO_KERNEL)
    conferir_ambos("lockdown negado pareado", "PERMISSAO_NEGADA", pacote7, {3: 1, 7: 1}, contexto=CTX_LOCKDOWN)
    conferir_ambos("ext4 negado pareado", "NOME_MODULO_NAO_AUTORIZADO",
                   publicar(versao=2, mods=(montar_modulo_elf("ext4"),)), {3: 1, 7: 1})
    conferir_ambos("alias de modulo do kernel negado pareado", "ALIAS_NAO_AUTORIZADO",
                   publicar(versao=2, mods=(montar_modulo_elf("nvidia", extra_modinfo=("alias=ext4",)),)), {3: 1, 7: 1})
    conferir_ambos("expirado pareado", "MANIFESTO_EXPIRADO",
                   publicar(versao=2, expira_em=AGORA - 1), {3: 1, 7: 1})
    restrita = caso.arquivo("politica restrita", caso.montar_politica({1: (7, 5), 2: (3,)}, permissoes=0))
    conferir_ambos("política atual recusa pacote aceito", "PERMISSAO_NEGADA", pacote7, {3: 1, 7: 1},
                   politica=restrita)
    novo = publicar(versao=2)
    conferir_ambos("recusa da versão nova preserva estado", "ENOKEY", novo, {3: 1, 7: 1},
                   modulo=montar_modulo_elf("nvidia_uvm", payload=b"alterado"))
    conferir_ambos("versão antiga ainda válida após recusa", "OK", pacote7, {3: 1, 7: 1})
    conferir_ambos("nova versão", "OK", novo, {3: 1, 7: 2})
    conferir_ambos("versão antiga após avanço", "ROLLBACK", pacote7, {3: 1, 7: 2})
    conferir_ambos("publicação diferente na mesma versão", "ROLLBACK",
                   publicar(versao=2, permissoes=ADM_CARGA_NORMAL | ADM_CARGA_LOCKDOWN), {3: 1, 7: 2})
    tabela = caso.tabela(2, ((COMPONENTE, 3),))
    gerir_ambos("revogar", "revogação comum", tabela, {3: 1, 7: 2})
    conferir_ambos("pacote 7 revogado", "REVOGADO", novo, {3: 1, 7: 2})
    conferir_ambos("pacote 3 revogado", "REVOGADO", pacote3, {3: 1, 7: 2})
    conferir_ambos("geração nova na versão seguinte", "OK", publicar(versao=3, geracao=3), {3: 1, 7: 3})
    conferir_ambos("alias coberto pelo padrão do fabricante", "OK",
                   publicar(versao=4, geracao=3,
                            mods=(montar_modulo_elf("nvidia", extra_modinfo=("alias=pci:v000010DEd*sv*sd*bc03sc00i00*",
                                                                             "alias=nvidia-modeset")),)),
                   {3: 1, 7: 4})
    return caso.casos


def main(padrao, enderecos, instrumentado):
    total = 0
    for verificador, formato, conjunto in ((padrao, 1, 44), (enderecos, 2, 44), (padrao, 1, 65), (padrao, 1, 87)):
        with tempfile.TemporaryDirectory() as pasta:
            total += testar(verificador, formato, conjunto, Path(pasta), conjunto == 44)
    print(f"{total} checagens de múltiplas raízes nas duas compilações e nos três conjuntos ML-DSA.")
    with tempfile.TemporaryDirectory() as pasta:
        total_reaproveitamento = testar_reaproveitamento_e_registro(instrumentado, Path(pasta))
    print(f"{total_reaproveitamento} checagens com contagem de verificações ML-DSA e registro antecipado.")
    with tempfile.TemporaryDirectory() as pasta:
        total_assinadas = testar_linha_de_base(instrumentado, Path(pasta))
    print(f"{total_assinadas} checagens da linha de base com assinatura por módulo.")
    with tempfile.TemporaryDirectory() as pasta:
        total_correcoes = testar_correcoes(padrao, Path(pasta))
    print(f"{total_correcoes} checagens de validade máxima, bordas de expiração, relógio e política.")
    total_equivalencia = 0
    for executavel, formato in ((padrao, 1), (enderecos, 2)):
        for conjunto in CHAVE_BYTES:
            with tempfile.TemporaryDirectory() as pasta:
                total_equivalencia += testar_equivalencia(executavel, formato, conjunto, Path(pasta))
    print(f"{total_equivalencia} checagens pareadas nas duas rotas, variantes e três conjuntos ML-DSA.")


if __name__ == "__main__":
    main(*sys.argv[1:])
