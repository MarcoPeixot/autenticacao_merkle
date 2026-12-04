import hashlib
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from ref.merkle import MerkleTree
from tools.conjuntos import corpo_declaracao_modulo

CHAVE_BYTES = {44: 1312, 65: 1952, 87: 2592}
KERNEL = hashlib.sha256(b"kernel do teste").digest()
MODULOS = (b"primeiro", b"segundo", b"terceiro", b"quarto", b"modulo complementar")
COMPONENTE = 42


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

    def montar_politica(self, arvores, permissoes=3):
        """Autoridade -> árvores autorizadas, todas com COMPONENTE e a mesma máscara."""
        politica = b"AMPO\x01" + bytes([self.conjunto]) + self.publicas[0] + struct.pack(">I", len(arvores))
        for autoridade in sorted(arvores):
            autorizadas = sorted(arvores[autoridade])
            politica += struct.pack(">I", autoridade) + self.publicas[autoridade] + struct.pack(">I", len(autorizadas))
            politica += b"".join(struct.pack(">IIQ", arvore, COMPONENTE, permissoes) for arvore in autorizadas)
        return politica

    def arquivo(self, nome, dados):
        caminho = self.pasta / nome
        caminho.write_bytes(dados)
        return caminho

    def assinar(self, corpo, autoridade):
        entrada = self.arquivo("corpo", corpo)
        return corpo + executar(
            "openssl", "pkeyutl", "-sign", "-rawin", "-inkey", self.chaves[autoridade], "-in", entrada
        )

    def tabela(self, versao, geracoes=(), autoridade=0):
        corpo = struct.pack(">4sBQI", b"AMRV", 1, versao, len(geracoes))
        corpo += b"".join(struct.pack(">IQ", componente, minimo) for componente, minimo in geracoes)
        return self.assinar(corpo, autoridade)

    def manifesto(self, *, arvore=7, autoridade=1, versao=1, componente=COMPONENTE, geracao=2,
                  permissoes=1, folhas=None, ajustar_niveis=0, formato=None, modulos=MODULOS):
        raiz, niveis, prova = montar_prova(arvore, componente, geracao, self.formato, modulos)
        corpo = struct.pack(
            ">4sBIIQ32sIB32sQ", b"AMMF", formato or self.formato, arvore, autoridade, versao, KERNEL,
            len(modulos) if folhas is None else folhas, niveis + ajustar_niveis, raiz, permissoes,
        )
        manifesto = self.assinar(corpo, autoridade if autoridade in self.chaves else 1)
        return manifesto, prova, raiz

    def argumentos(self, nome, manifesto, prova, *, modulo=MODULOS[-1], componente=COMPONENTE,
                   geracao=2, kernel=KERNEL, politica=None):
        return (
            "complementar", politica or self.politica, self.estado, kernel.hex(),
            self.arquivo(nome + ".manifesto", manifesto), str(componente), str(geracao),
            self.arquivo(nome + ".modulo", modulo), self.arquivo(nome + ".prova", prova),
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

    def gerir(self, comando, nome, motivo, tabela, *, assinaturas=None):
        argumentos = comando, self.politica, self.estado, self.arquivo(nome, tabela)
        self.conferir(nome, motivo, argumentos, assinaturas=assinaturas)


def testar(executavel, formato, conjunto, pasta, completo):
    caso = Cenario(pasta, executavel, formato, conjunto)
    inicial = caso.tabela(1)
    caso.gerir("iniciar", "assinante errado", "ASSINATURA_INVALIDA", caso.tabela(1, autoridade=1))
    caso.gerir("iniciar", "provisionar", "OK", inicial)
    caso.gerir("iniciar", "preservar estado", "ESTADO_EXISTENTE", inicial)

    manifesto, prova, raiz = caso.manifesto()
    caso.verificar("aceite", "OK", manifesto, prova, raiz)
    manifesto_v2, _, _ = caso.manifesto(versao=2)
    caso.verificar("atualizar", "OK", manifesto_v2, prova, raiz)
    caso.verificar("versao antiga", "ROLLBACK", manifesto, prova, raiz)
    if not completo:
        return caso.casos

    caso.verificar("assinatura alterada", "ASSINATURA_INVALIDA",
                   manifesto_v2[:-1] + bytes([manifesto_v2[-1] ^ 1]), prova)
    caso.verificar("assinatura truncada", "FORMATO_INVALIDO", manifesto_v2[:-1], prova)
    caso.verificar("kernel", "KERNEL_INCOMPATIVEL", manifesto_v2, prova, kernel=bytes(32))
    caso.verificar("prova curta", "ENOPKG", manifesto_v2, prova[:-1], raiz)
    caso.verificar("posicao", "POSICAO_INVALIDA", manifesto_v2, struct.pack(">I", len(MODULOS)) + prova[4:], raiz)
    caso.verificar("modulo alterado", "ENOKEY", manifesto_v2, prova, raiz, modulo=b"outro")
    caso.verificar("geracao divergente", "ENOKEY", manifesto_v2, prova, raiz, geracao=3)
    invalido, _, _ = caso.manifesto(versao=3, ajustar_niveis=1)
    caso.verificar("niveis", "FORMATO_INVALIDO", invalido, prova, raiz)
    vazio, _, _ = caso.manifesto(versao=3, folhas=0)
    caso.verificar("arvore complementar vazia", "FORMATO_INVALIDO", vazio, prova, raiz)
    outro_formato, _, _ = caso.manifesto(versao=2, formato=3 - formato)
    caso.verificar("formato de manifesto", "FORMATO_INVALIDO", outro_formato, prova)
    principal, prova_principal, _ = caso.manifesto(arvore=0)
    caso.verificar("manifesto da arvore principal", "FORMATO_INVALIDO", principal, prova_principal)

    desconhecido, _, _ = caso.manifesto(versao=2, autoridade=3)
    caso.verificar("autoridade desconhecida", "AUTORIDADE_NAO_AUTORIZADA", desconhecido, prova)
    fora_da_politica, _, _ = caso.manifesto(versao=2, autoridade=2)
    caso.verificar("autoridade fora da arvore", "AUTORIDADE_NAO_AUTORIZADA", fora_da_politica, prova)
    sem_dono, prova_sem_dono, _ = caso.manifesto(arvore=9)
    caso.verificar("arvore fora da politica", "AUTORIDADE_NAO_AUTORIZADA", sem_dono, prova_sem_dono)
    ambigua = caso.arquivo("politica ambigua", caso.montar_politica({1: (7,), 2: (3, 7)}))
    caso.verificar("arvore com duas autoridades", "AUTORIDADE_NAO_AUTORIZADA", manifesto_v2, prova,
                   politica=ambigua)
    sem_permissao, _, _ = caso.manifesto(versao=3, permissoes=9)
    caso.verificar("permissao", "PERMISSAO_NEGADA", sem_permissao, prova, raiz)
    outro_componente, prova_componente, raiz_componente = caso.manifesto(versao=3, componente=0)
    caso.verificar("componente", "COMPONENTE_NAO_AUTORIZADO", outro_componente, prova_componente,
                   raiz_componente, componente=0)
    politica_incompleta = caso.arquivo("politica incompleta", b"AMPO\x01" + bytes([conjunto]) + bytes(4))
    caso.verificar("politica incompleta", "FORMATO_INVALIDO", manifesto_v2, prova, politica=politica_incompleta)

    outro, prova_outra, raiz_outra = caso.manifesto(arvore=3, autoridade=2)
    caso.verificar("prova de outra arvore", "ENOKEY", outro, prova, raiz_outra, 2)
    caso.verificar("versao por arvore", "OK", outro, prova_outra, raiz_outra, 2)
    manifesto_v3, _, _ = caso.manifesto(versao=3)
    caso.verificar("recusa preserva versao", "ENOKEY", manifesto_v3, prova, raiz, modulo=b"outro")
    caso.verificar("versao anterior preservada", "OK", manifesto_v2, prova, raiz)
    mesma_versao, _, _ = caso.manifesto(versao=2, permissoes=3)
    caso.verificar("mesma versao com outro manifesto", "ROLLBACK", mesma_versao, prova, raiz)
    reassinado, _, _ = caso.manifesto(versao=2)
    caso.verificar("mesma versao reassinada", "OK", reassinado, prova, raiz)

    unico = (MODULOS[0],)
    uma_folha, prova_uma, raiz_uma = caso.manifesto(arvore=5, modulos=unico)
    caso.verificar("arvore de uma folha", "OK", uma_folha, prova_uma, raiz_uma, modulo=unico[0])

    revogacao = caso.tabela(2, ((COMPONENTE, 3),))
    caso.gerir("revogar", "tabela de outro assinante", "ASSINATURA_INVALIDA", caso.tabela(2, ((COMPONENTE, 3),), autoridade=1))
    caso.gerir("revogar", "revogar", "OK", revogacao)
    caso.gerir("revogar", "repetir revogacao", "OK", caso.tabela(2, ((COMPONENTE, 3),)))
    caso.gerir("revogar", "tabela antiga com os mesmos minimos", "ROLLBACK", caso.tabela(1, ((COMPONENTE, 3),)))
    caso.gerir("revogar", "tabela antiga", "ROLLBACK", inicial)
    caso.gerir("revogar", "mesma versao de tabela", "ROLLBACK", caso.tabela(2, ((COMPONENTE, 4),)))
    caso.gerir("revogar", "diminuir minimo", "REVOGACAO_REGRESSIVA", caso.tabela(3))
    caso.verificar("geracao revogada", "REVOGADO", manifesto_v3, prova, raiz)
    recente, prova_recente, raiz_recente = caso.manifesto(versao=3, geracao=3)
    caso.verificar("geracao permitida", "OK", recente, prova_recente, raiz_recente, geracao=3)

    versao4, _, _ = caso.manifesto(versao=4, geracao=3)
    versao5, _, _ = caso.manifesto(versao=5, geracao=3)
    args4 = caso.argumentos("simultaneo4", versao4, prova_recente, geracao=3)
    args5 = caso.argumentos("simultaneo5", versao5, prova_recente, geracao=3)
    with ThreadPoolExecutor(max_workers=2) as processos:
        baixa = processos.submit(caso.conferir, "versao 4 concorrente", ("OK", "ROLLBACK"), args4, raiz_recente)
        alta = processos.submit(caso.conferir, "versao 5 concorrente", "OK", args5, raiz_recente)
        baixa.result()
        alta.result()
    caso.conferir("estado depois de concorrencia", "ROLLBACK", args4, raiz_recente)
    return caso.casos


def testar_reaproveitamento(executavel, pasta):
    caso = Cenario(pasta, executavel, 1, 44)
    inicial = caso.tabela(1)
    caso.gerir("iniciar", "provisionar para reaproveitamento", "OK", inicial, assinaturas=1)

    manifesto, prova, raiz = caso.manifesto()
    _, _, outra_prova = montar_prova(7, COMPONENTE, 2, 1, posicao=0)
    estado_inicial = caso.estado.read_bytes()
    caso.verificar("recusa não autentica pacote", "ENOKEY", manifesto, prova, raiz, modulo=b"alterado", assinaturas=1)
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

    nova_tabela = caso.tabela(2, ((COMPONENTE, 3),))
    caso.gerir("revogar", "atualizar estado aquecido", "OK", nova_tabela, assinaturas=1)
    caso.verificar("revogação aplicada no reaproveitamento", "REVOGADO", manifesto, prova, raiz, assinaturas=0)

    registro = struct.pack(">IQ", 7, 1) + hashlib.sha256(manifesto[:98]).digest()
    antigo = b"AMES\x01" + struct.pack(">I", len(inicial)) + inicial + struct.pack(">I", 1) + registro
    caso.estado.write_bytes(antigo)
    caso.verificar("estado legado exige assinatura", "OK", manifesto, prova, raiz, assinaturas=1)
    if caso.estado.read_bytes()[:5] != b"AMES\x02":
        raise AssertionError("o estado legado não ganhou o comprovante")
    caso.verificar("estado legado migrado reaproveita assinatura", "OK", manifesto, prova, raiz, assinaturas=0)
    return caso.casos


def testar_linha_de_base(executavel, pasta):
    caso = Cenario(pasta, executavel, 1, 44)
    caso.gerir("iniciar", "estado da linha de base", "OK", caso.tabela(1), assinaturas=1)
    publicacao = hashlib.sha256(b"publicacao 1").digest()

    def declarar(modulo, *, pacote=7, autoridade=1, versao=1, permissoes=1, componente=COMPONENTE,
                 geracao=2, id_publicacao=publicacao, kernel=KERNEL):
        corpo = corpo_declaracao_modulo(pacote, autoridade, versao, kernel, permissoes, id_publicacao,
                                       componente, geracao, modulo)
        return caso.assinar(corpo, autoridade if autoridade in caso.chaves else 1)

    def verificar(nome, motivo, declaracao, modulo, reconhecida=True, assinaturas=1):
        args = ("modulo-assinado", caso.politica, caso.estado, KERNEL.hex(),
                caso.arquivo(nome + ".decl", declaracao), caso.arquivo(nome + ".modulo", modulo))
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
              declarar(primeiro, kernel=bytes(32)), primeiro, reconhecida=False)
    verificar("permissões da assinatura por módulo", "PERMISSAO_NEGADA",
              declarar(primeiro, versao=2, permissoes=8), primeiro)
    verificar("componente da assinatura por módulo", "COMPONENTE_NAO_AUTORIZADO",
              declarar(primeiro, versao=2, componente=0), primeiro)
    if caso.estado.read_bytes() != estado_v1:
        raise AssertionError("declarações da mesma versão ou recusadas mudaram o estado")

    verificar("versão nova na linha de base", "OK", declarar(primeiro, versao=2), primeiro)
    verificar("rollback na linha de base", "ROLLBACK", declaracao1, primeiro)
    caso.gerir("revogar", "revogação na linha de base", "OK", caso.tabela(2, ((COMPONENTE, 3),)), assinaturas=1)
    verificar("geração revogada na linha de base", "REVOGADO", declarar(primeiro, versao=2), primeiro)
    verificar("geração permitida na linha de base", "OK", declarar(primeiro, versao=2, geracao=3), primeiro)
    return caso.casos


def tabela_e_versoes(arquivo):
    estado = arquivo.read_bytes()
    assert estado[:5] in (b"AMES\x01", b"AMES\x02")
    tamanho, = struct.unpack_from(">I", estado, 5)
    fim_tabela = 9 + tamanho
    total, = struct.unpack_from(">I", estado, fim_tabela)
    inicio_versoes = fim_tabela + 4
    largura = {1: 44, 2: 76}[estado[4]]
    assert len(estado) == inicio_versoes + total * largura
    versoes = dict(struct.unpack_from(">IQ", estado, inicio_versoes + i * largura) for i in range(total))
    return estado[9:fim_tabela], versoes


def testar_equivalencia(executavel, formato, conjunto, pasta):
    caso = Cenario(pasta, executavel, formato, conjunto)
    estados = tuple(pasta / f"estado-{rota}" for rota in ("merkle", "assinado"))
    inicial = caso.tabela(1)

    def gerir_ambos(comando, nome, tabela, versoes):
        for estado in estados:
            caso.estado = estado
            caso.gerir(comando, nome, "OK", tabela)
            assert tabela_e_versoes(estado) == (tabela, versoes), nome

    def publicar(*, arvore=7, autoridade=1, versao=1, geracao=2, permissoes=1, mods=MODULOS):
        manifesto, prova, raiz = caso.manifesto(
            arvore=arvore, autoridade=autoridade, versao=versao, geracao=geracao,
            permissoes=permissoes, modulos=mods,
        )
        publicacao = hashlib.sha256(b"".join(hashlib.sha256(m).digest() for m in mods)).digest()
        corpo = corpo_declaracao_modulo(arvore, autoridade, versao, KERNEL, permissoes, publicacao,
                                       COMPONENTE, geracao, mods[-1])
        return manifesto, prova, raiz, caso.assinar(corpo, autoridade), mods[-1], geracao, autoridade

    def conferir_ambos(nome, motivo, dados, versoes, *, modulo=None, kernel=KERNEL, politica=None):
        manifesto, prova, raiz, assinatura, original, geracao, autoridade = dados
        reconhecida = motivo not in {"AUTORIDADE_NAO_AUTORIZADA", "KERNEL_INCOMPATIVEL"}
        modulo = original if modulo is None else modulo
        antes = [estado.read_bytes() for estado in estados]
        for estado, anterior in zip(estados, antes):
            caso.estado = estado
            if estado == estados[0]:
                caso.verificar(nome, motivo, manifesto, prova, raiz if reconhecida else None, autoridade,
                               modulo=modulo, geracao=geracao, kernel=kernel, politica=politica)
            else:
                argumentos = ("modulo-assinado", politica or caso.politica, estado, kernel.hex(),
                              caso.arquivo(nome + ".decl", assinatura),
                              caso.arquivo(nome + ".modulo", modulo))
                caso.conferir(nome, motivo, argumentos, b"" if reconhecida else None, autoridade)
            if motivo != "OK" and estado.read_bytes() != anterior:
                raise AssertionError(f"{nome}: recusa alterou o estado de {estado.name}")
            assert tabela_e_versoes(estado)[1] == versoes, nome
        assert tabela_e_versoes(estados[0]) == tabela_e_versoes(estados[1]), nome

    gerir_ambos("iniciar", "provisionamento pareado", inicial, {})
    pacote7 = publicar()
    pacote3 = publicar(arvore=3, autoridade=2, mods=(b"outro pacote",))
    conferir_ambos("pacote 7 aceito", "OK", pacote7, {7: 1})
    conferir_ambos("pacote 3 aceito sem afetar o 7", "OK", pacote3, {3: 1, 7: 1})
    conferir_ambos("módulo de outro pacote", "ENOKEY", pacote7, {3: 1, 7: 1}, modulo=pacote3[4])
    conferir_ambos("autoridade fora do escopo", "AUTORIDADE_NAO_AUTORIZADA",
                   publicar(autoridade=2, versao=2), {3: 1, 7: 1})
    conferir_ambos("kernel diferente", "KERNEL_INCOMPATIVEL", pacote7, {3: 1, 7: 1}, kernel=bytes(32))
    restrita = caso.arquivo("politica restrita", caso.montar_politica({1: (7, 5), 2: (3,)}, permissoes=0))
    conferir_ambos("política atual recusa pacote aceito", "PERMISSAO_NEGADA", pacote7, {3: 1, 7: 1},
                   politica=restrita)
    novo = publicar(versao=2)
    conferir_ambos("recusa da versão nova preserva estado", "ENOKEY", novo, {3: 1, 7: 1}, modulo=b"alterado")
    conferir_ambos("versão antiga ainda válida após recusa", "OK", pacote7, {3: 1, 7: 1})
    conferir_ambos("nova versão", "OK", novo, {3: 1, 7: 2})
    conferir_ambos("versão antiga após avanço", "ROLLBACK", pacote7, {3: 1, 7: 2})
    conferir_ambos("publicação diferente na mesma versão", "ROLLBACK", publicar(versao=2, permissoes=3), {3: 1, 7: 2})
    tabela = caso.tabela(2, ((COMPONENTE, 3),))
    gerir_ambos("revogar", "revogação comum", tabela, {3: 1, 7: 2})
    conferir_ambos("pacote 7 revogado", "REVOGADO", novo, {3: 1, 7: 2})
    conferir_ambos("pacote 3 revogado", "REVOGADO", pacote3, {3: 1, 7: 2})
    conferir_ambos("geração nova na versão seguinte", "OK", publicar(versao=3, geracao=3), {3: 1, 7: 3})
    return caso.casos


def main(padrao, enderecos, instrumentado):
    total = 0
    for verificador, formato, conjunto in ((padrao, 1, 44), (enderecos, 2, 44), (padrao, 1, 65), (padrao, 1, 87)):
        with tempfile.TemporaryDirectory() as pasta:
            total += testar(verificador, formato, conjunto, Path(pasta), conjunto == 44)
    print(f"{total} checagens de múltiplas raízes nas duas compilações e nos três conjuntos ML-DSA.")
    with tempfile.TemporaryDirectory() as pasta:
        total_reaproveitamento = testar_reaproveitamento(instrumentado, Path(pasta))
    print(f"{total_reaproveitamento} checagens com contagem de verificações ML-DSA.")
    with tempfile.TemporaryDirectory() as pasta:
        total_assinadas = testar_linha_de_base(instrumentado, Path(pasta))
    print(f"{total_assinadas} checagens da linha de base com assinatura por módulo.")
    total_equivalencia = 0
    for executavel, formato in ((padrao, 1), (enderecos, 2)):
        for conjunto in CHAVE_BYTES:
            with tempfile.TemporaryDirectory() as pasta:
                total_equivalencia += testar_equivalencia(executavel, formato, conjunto, Path(pasta))
    print(f"{total_equivalencia} checagens pareadas nas duas rotas, variantes e três conjuntos ML-DSA.")


if __name__ == "__main__":
    main(*sys.argv[1:])
