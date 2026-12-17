"""Teste de mutação do verificador em C, regra por regra.

Cada mutação tira uma checagem do verificador numa cópia do repositório e roda
``make -C verifier test`` (no Debian 13 pelo Docker ou localmente com ``--local``).
A mutação é acusada quando algum caso muda de resultado. Se ela sobrevive,
nenhum teste depende daquela checagem, ou outra checagem já cobre o caso.

Cada mutação diz a regra da especificação (``spec/README.md``, numerada na
ordem de aplicação R1..R7) e a violação do modelo de ameaças
(``docs/modelo-de-ameacas.md``) que a checagem ajuda a barrar.

Uso, a partir da raiz do repositório:

    python3 -m tools.mutar_verificador                  # no Docker (Debian 13)
    python3 -m tools.mutar_verificador --local          # no host (requer OpenSSL >= 3.5)
    python3 -m tools.mutar_verificador --local --gravar # também grava em docs/
"""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import List, NamedTuple, Optional, Sequence, Tuple

from tools.comparar_com_patch import APOIO, IMAGEM, docker

RAIZ_DO_REPOSITORIO = Path(__file__).resolve().parent.parent
SAIDA = RAIZ_DO_REPOSITORIO / "docs" / "mutacoes-do-verificador.md"
PASTAS = ("verifier", "tools", "ref", "vectors")
COMANDO_DOCKER = "make -s -C /repo/verifier BUILD_DIR=/tmp/b test"


class Mutacao(NamedTuple):
    regras: Tuple[str, ...]
    violacao: str
    descricao: str
    trocas: Tuple[Tuple[str, str, str], ...]  # (arquivo, trecho original, trecho mutado)
    sobrevive_porque: Optional[str] = None  # preenchido quando sobreviver é o esperado


MUTACOES: Sequence[Mutacao] = (
    # --- R1 / R4 / R5: prova de Merkle e raiz ---
    Mutacao(("R1", "R5"), "V1", "raiz não comparada no fim do caminho", (
        ("verifier/merkle.c",
         "    resultado = memcmp(atual, raiz->hash, HASH_BYTES) == 0 ? MERKLE_OK : MERKLE_ENOKEY;",
         "    resultado = MERKLE_OK;"),
    )),
    Mutacao(("R1", "R4"), "V1", "tamanho da prova não conferido com a profundidade", (
        ("verifier/merkle.c",
         "    if (tamanho_irmaos % HASH_BYTES != 0 || tamanho_irmaos / HASH_BYTES != raiz->niveis)",
         "    if (tamanho_irmaos % HASH_BYTES != 0)"),
    )),
    # --- R2: assinatura, comprovante, autoridade única e id_kernel ---
    Mutacao(("R2",), "V1", "assinatura do manifesto não conferida", (
        ("verifier/mrauth.c",
         "        if (motivo != MERKLE_OK)\n            return motivo;",
         "        (void)motivo;"),
    )),
    Mutacao(("R2",), "V1", "comprovante não inclui a assinatura do manifesto", (
        ("verifier/mrauth.c",
         "EVP_DigestUpdate(ctx, manifesto.dados, manifesto.tamanho)",
         "EVP_DigestUpdate(ctx, manifesto.dados, MANIFESTO_BYTES)"),
    )),
    Mutacao(("R2",), "V1", "comprovante não inclui a chave pública", (
        ("verifier/mrauth.c",
         "        EVP_DigestUpdate(ctx, politica->chave_autoridade, conjunto->chave_bytes) == 1 &&\n",
         ""),
    )),
    Mutacao(("R2",), "V1", "autorização da autoridade para a árvore não conferida", (
        ("verifier/mrauth.c",
         "    if (!politica->autoriza_arvore || politica->arvore_ambigua)",
         "    if (politica->arvore_ambigua)"),
    )),
    Mutacao(("R2",), "V1", "árvore com duas autoridades aceita", (
        ("verifier/mrauth.c",
         "    if (!politica->autoriza_arvore || politica->arvore_ambigua)",
         "    if (!politica->autoriza_arvore)"),
    )),
    Mutacao(("R2",), "V1", "manifesto complementar com árvore 0, a da imagem, aceito na leitura", (
        ("verifier/formatos.c",
         "    return saida->arvore != 0 && saida->autoridade != 0 && saida->versao != 0 &&",
         "    return saida->autoridade != 0 && saida->versao != 0 &&"),
    )),
    Mutacao(("R2",), "V1", "identificador do kernel (AMKI) não conferido", (
        ("verifier/mrauth.c",
         "    if (memcmp(kernel, kernel_assinado, HASH_BYTES) != 0)",
         "    if (0)"),
    )),
    # --- R3: frescor temporal, relógio monotônico e versão da árvore ---
    Mutacao(("R3",), "V3", "relógio regressivo na verificação não recusado", (
        ("verifier/mrauth.c",
         "    if (agora < estado->ultimo_tempo)\n        return MERKLE_RELOGIO_REGRESSIVO;",
         "    if (0)\n        return MERKLE_RELOGIO_REGRESSIVO;"),
    )),
    Mutacao(("R3",), "V3", "expiração da tabela de revogação na carga não conferida", (
        ("verifier/mrauth.c",
         "    if (agora > estado->revogacao.expira_em)\n        return MERKLE_REVOGACAO_EXPIRADA;",
         "    if (0)\n        return MERKLE_REVOGACAO_EXPIRADA;"),
    )),
    Mutacao(("R3",), "V3", "expiração do manifesto não conferida", (
        ("verifier/mrauth.c",
         "    if (agora > expira_em)\n        return MERKLE_MANIFESTO_EXPIRADO;",
         "    if (0)\n        return MERKLE_MANIFESTO_EXPIRADO;"),
    )),
    Mutacao(("R3",), "V3", "versão menor que a aceita passa", (
        ("verifier/mrauth.c",
         "        if (versao < versao_anterior)\n            return MERKLE_ROLLBACK;",
         "        if (0)\n            return MERKLE_ROLLBACK;"),
    )),
    Mutacao(("R3",), "V3", "outro manifesto com a versão aceita passa", (
        ("verifier/mrauth.c",
         "        if (versao == versao_anterior && memcmp(resumo, aceito + VERSAO_RESUMO, HASH_BYTES) != 0)",
         "        if (0 && versao == versao_anterior && memcmp(resumo, aceito + VERSAO_RESUMO, HASH_BYTES) != 0)"),
    )),
    Mutacao(("R3",), "V3", "versão aceita não gravada no estado", (
        ("verifier/mrauth.c",
         "    bool atualizar_estado = !conferida || entrada->agora > estado.ultimo_tempo;\n"
         "    if (decisao.motivo == MERKLE_OK && atualizar_estado &&\n"
         "        !montar_estado(entrada->agora, estado.revogacao.bruta, &estado.versoes, &aceitar, estado_novo))",
         "    bool atualizar_estado = false;\n"
         "    (void)aceitar;\n"
         "    if (decisao.motivo == MERKLE_OK && atualizar_estado &&\n"
         "        !montar_estado(entrada->agora, estado.revogacao.bruta, &estado.versoes, &aceitar, estado_novo))"),
    )),
    # --- R4: estrutura da árvore complementar ---
    Mutacao(("R4",), "V1", "profundidade do manifesto não conferida", (
        ("verifier/mrauth.c",
         "    if (manifesto->numero_folhas == 0 || manifesto->raiz.niveis != profundidade(manifesto->numero_folhas))",
         "    if (manifesto->numero_folhas == 0)"),
    )),
    Mutacao(("R4",), "V1", "árvore com zero folhas não recusada de cara", (
        ("verifier/mrauth.c",
         "    if (manifesto->numero_folhas == 0 || manifesto->raiz.niveis != profundidade(manifesto->numero_folhas))",
         "    if (manifesto->raiz.niveis != profundidade(manifesto->numero_folhas))"),
    ), sobrevive_porque=(
        "zero folhas pede profundidade 1 e nenhuma posição é menor que zero, "
        "então R4 recusa pela profundidade ou pela posição"
    )),
    Mutacao(("R4",), "V1", "posição não conferida com o número de folhas", (
        ("verifier/merkle.c",
         "    if (complementar && posicao >= complementar->numero_folhas)",
         "    if (0)"),
    )),
    # --- R5: folha complementar vinculada à árvore ---
    Mutacao(("R5",), "V1", "folha sem o número da árvore, no C e no gerador dos testes", (
        ("verifier/merkle.c",
         "        gravar_u32(folha + 1, complementar->arvore);",
         "        gravar_u32(folha + 1, 0);"),
        ("tools/testar_mrauth.py",
         'prefixo = struct.pack(">BIIIQ", 3, arvore, posicao, componente, geracao)',
         'prefixo = struct.pack(">BIIIQ", 3, 0, posicao, componente, geracao)'),
    )),
    # --- R6: revogação por geração mínima e atualização de tabela ---
    Mutacao(("R6",), "V3", "geração mínima não conferida", (
        ("verifier/mrauth.c",
         "    if (geracao < valor_registro(&estado->revogacao.geracoes, componente))",
         "    if (0)"),
    )),
    Mutacao(("R6",), "V3", "assinatura da tabela inicial não conferida", (
        ("verifier/mrauth.c",
         "    if (motivo != MERKLE_OK)\n        return motivo;\n    if (agora > revogacao.expira_em)",
         "    (void)motivo;\n    if (agora > revogacao.expira_em)"),
    )),
    Mutacao(("R6",), "V3", "expiração da tabela inicial não conferida", (
        ("verifier/mrauth.c",
         "    if (agora > revogacao.expira_em)\n        return MERKLE_REVOGACAO_EXPIRADA;",
         "    if (0)\n        return MERKLE_REVOGACAO_EXPIRADA;"),
    )),
    Mutacao(("R6",), "V3", "assinatura da tabela nova não conferida", (
        ("verifier/mrauth.c",
         "    if (motivo != MERKLE_OK)\n        return motivo;\n    if (agora < estado.ultimo_tempo)",
         "    (void)motivo;\n    if (agora < estado.ultimo_tempo)"),
    )),
    Mutacao(("R6",), "V3", "relógio regressivo na atualização da tabela não conferido", (
        ("verifier/mrauth.c",
         "    if (agora < estado.ultimo_tempo)\n        return MERKLE_RELOGIO_REGRESSIVO;",
         "    if (0)\n        return MERKLE_RELOGIO_REGRESSIVO;"),
    )),
    Mutacao(("R6",), "V3", "expiração da tabela nova não conferida", (
        ("verifier/mrauth.c",
         "    if (agora > nova.expira_em)\n        return MERKLE_REVOGACAO_EXPIRADA;",
         "    if (0)\n        return MERKLE_REVOGACAO_EXPIRADA;"),
    )),
    Mutacao(("R6",), "V3", "tabela com versão menor que a aceita passa", (
        ("verifier/mrauth.c",
         "    if (nova.versao < anterior->versao)\n        return MERKLE_ROLLBACK;",
         "    if (0)\n        return MERKLE_ROLLBACK;"),
    )),
    Mutacao(("R6",), "V3", "outra tabela com a versão aceita passa", (
        ("verifier/mrauth.c",
         "            return MERKLE_OK;\n        }\n        return MERKLE_ROLLBACK;",
         "            return MERKLE_OK;\n        }\n        return MERKLE_OK;"),
    )),
    Mutacao(("R6",), "V3", "geração mínima reduzida numa tabela nova", (
        ("verifier/mrauth.c",
         "        if (valor_registro(&nova.geracoes, ler_u32(registro)) < ler_u64(registro + 4))",
         "        if (0)"),
    )),
    # --- R7: metadados ELF, vínculo componente->nome e máscara de admissão pré-carga ---
    Mutacao(("R7",), "V2", "divergência entre .modinfo e .gnu.linkonce.this_module não conferida", (
        ("verifier/elf.c",
         "    if (tem_nome_modinfo && tem_nome_this) {\n"
         "        if (tamanho_nome_modinfo != tamanho_nome_this ||\n"
         "            memcmp(nome_modinfo, nome_this, tamanho_nome_modinfo) != 0)\n"
         "            return false;\n"
         "    }",
         "    (void)tem_nome_this;"),
    )),
    Mutacao(("R7",), "V2", "componente da autorização não conferido", (
        ("verifier/formatos.c",
         "                if (atual == componente) {\n"
         "                    saida->autoriza_componente = true;",
         "                if (1) {\n"
         "                    saida->autoriza_componente = true;"),
    )),
    Mutacao(("R7",), "V2", "nome ELF do módulo não conferido na lista do componente", (
        ("verifier/mrauth.c",
         "    if (!lista_nomes_contem(&politica->nomes_autorizados, elf.nome, elf.tamanho_nome))\n"
         "        return MERKLE_NOME_MODULO_NAO_AUTORIZADO;",
         "    if (0)\n"
         "        return MERKLE_NOME_MODULO_NAO_AUTORIZADO;"),
    )),
    Mutacao(("R7",), "V2", "gate de lockdown (ADM_CARGA_LOCKDOWN) não exigido", (
        ("verifier/mrauth.c",
         "    uint64_t exigidas = (contexto_carga & CTX_LOCKDOWN) ? ADM_CARGA_LOCKDOWN : ADM_CARGA_NORMAL;",
         "    uint64_t exigidas = ADM_CARGA_NORMAL;"),
    )),
    Mutacao(("R7",), "V2", "gate de pós-boot (ADM_CARGA_POS_BOOT) não exigido", (
        ("verifier/mrauth.c",
         "    if (contexto_carga & CTX_POS_BOOT)\n        exigidas |= ADM_CARGA_POS_BOOT;",
         "    if (0)\n        exigidas |= ADM_CARGA_POS_BOOT;"),
    )),
    Mutacao(("R7",), "V2", "gate de licença proprietária (ADM_MODULO_PROPRIETARIO) não exigido", (
        ("verifier/mrauth.c",
         "    if (elf.proprietario)\n        exigidas |= ADM_MODULO_PROPRIETARIO;",
         "    if (0)\n        exigidas |= ADM_MODULO_PROPRIETARIO;"),
    )),
    Mutacao(("R7",), "V2", "gate de sombreamento da árvore principal (ADM_SUBSTITUIR_PRINCIPAL) não exigido", (
        ("verifier/mrauth.c",
         "    if (lista_nomes_contem(&politica->nomes_principais, elf.nome, elf.tamanho_nome))\n"
         "        exigidas |= ADM_SUBSTITUIR_PRINCIPAL;",
         "    if (0)\n"
         "        exigidas |= ADM_SUBSTITUIR_PRINCIPAL;"),
    )),
    Mutacao(("R7",), "V2", "gate de livepatch (ADM_LIVEPATCH) não exigido", (
        ("verifier/mrauth.c",
         "    if (elf.livepatch)\n        exigidas |= ADM_LIVEPATCH;",
         "    if (0)\n        exigidas |= ADM_LIVEPATCH;"),
    )),
    Mutacao(("R7",), "V2", "permissões pedidas acima da máscara da política aceitas", (
        ("verifier/mrauth.c",
         "    if ((permissoes & ~politica->permissoes_autorizadas) != 0)\n        return MERKLE_PERMISSAO_NEGADA;",
         "    if (0)\n        return MERKLE_PERMISSAO_NEGADA;"),
    )),
    Mutacao(("R7",), "V2", "requisitos de admissão da carga não conferidos", (
        ("verifier/mrauth.c",
         "    if ((exigidas & ~permissoes) != 0)\n        return MERKLE_PERMISSAO_NEGADA;",
         "    if (0)\n        return MERKLE_PERMISSAO_NEGADA;"),
    )),
    # Revisão do PR #8: checagens novas e checagens que não tinham teste.
    Mutacao(("R7",), "V2", "carga normal não exige ADM_CARGA_NORMAL", (
        ("verifier/mrauth.c", ": ADM_CARGA_NORMAL;", ": 0;"),
    )),
    Mutacao(("R7",), "V2", "livepatch= só conta com valor Y", (
        ("verifier/elf.c", "            eh_livepatch = true;", "            eh_livepatch = len == 11 && entrada[10] == 'Y';"),
    )),
    # Feedback da S4: alias= entra em modules.alias, que o modprobe consulta antes de modules.builtin.
    Mutacao(("R7",), "V2", "alias= não conferido nos padrões da política", (
        ("verifier/mrauth.c", "            return MERKLE_ALIAS_NAO_AUTORIZADO;", "            continue;"),
    )),
    Mutacao(("R7",), "V2", "só o primeiro alias= é conferido", (
        ("verifier/mrauth.c", "    while (proximo_alias(&elf, &posicao_alias, &alias)) {", "    if (proximo_alias(&elf, &posicao_alias, &alias)) {"),
    )),
    Mutacao(("R7",), "V2", "padrão exato de alias tratado como prefixo", (
        ("verifier/formatos.c", "        bool curinga = p[n - 1] == '*';", "        bool curinga = true;"),
    )),
    Mutacao(("R7",), "V2", "'*' do padrão entra na comparação do prefixo", (
        ("verifier/formatos.c", "        size_t prefixo = curinga ? n - 1 : n;", "        size_t prefixo = n;"),
    )),
    Mutacao(("R7",), "V2", "'-' do alias não normalizado para '_'", (
        ("verifier/formatos.c", "    return c == '-' ? '_' : c;", "    return c;"),
    )),
    Mutacao(("R7",), "V2", "padrão de alias sem prefixo aceito na política", (
        ("verifier/formatos.c", "    if (prefixo == 0)\n        return false;\n    for (size_t i = 0; i < prefixo; i++) {", "    for (size_t i = 0; i < prefixo; i++) {"),
    )),
    Mutacao(("R7",), "V2", "curingas '*', '?', '[', ']' e '\\' aceitos dentro do padrão de alias", (
        ("verifier/formatos.c",
         " || p[i] == '*' || p[i] == '?' || p[i] == '[' || p[i] == ']' || p[i] == '\\\\' ||\n            p[i] == '-')",
         " ||\n            p[i] == '-')"),
    )),
    Mutacao(("R7",), "V2", "byte fora de 0x21..0x7E na cauda do alias aceito", (
        ("verifier/formatos.c", "        if (alias[k] < 0x21 || alias[k] > 0x7e)\n            return false;",
         "        if (0)\n            return false;"),
    )),
    Mutacao(("R7",), "V2", "alias sem '=' ignorado", (
        ("verifier/elf.c", "(n == 5 || modinfo.dados[inicio + 5] == '=')", "modinfo.dados[inicio + 5] == '='"),
    )),
    Mutacao(("R7",), "V2", "ordem dos padrões de alias não conferida", (
        ("verifier/formatos.c",
         "        if (anterior != NULL && comparar_bytes(anterior, tam_anterior, padrao, tam) >= 0)\n            return false;\n", ""),
    )),
    Mutacao(("R7",), "V2", ".modinfo sem \\0 final aceita", (
        ("verifier/elf.c", " || modinfo.tamanho == 0 || modinfo.dados[modinfo.tamanho - 1] != '\\0')", ")"),
    )),
    Mutacao(("R7",), "V2", ".modinfo duplicada aceita", (
        ("verifier/elf.c", "            if (tem_modinfo || type == SHT_NOBITS", "            if (type == SHT_NOBITS"),
    )),
    Mutacao(("R7",), "V2", "módulo sem license= não é tratado como proprietário", (
        ("verifier/elf.c", "    saida->proprietario = (!tem_licenca) || licenca_nao_gpl;",
         "    saida->proprietario = licenca_nao_gpl;"),
    )),
    Mutacao(("R7",), "V2", "nome só em .gnu.linkonce.this_module recusado", (
        ("verifier/elf.c", "    } else if (tem_nome_this) {", "    } else if (0) {"),
    )),
    Mutacao(("R7",), "V2", "nome do arquivo não conferido com o nome do ELF", (
        ("verifier/mrauth.c",
         "    if (!nome_do_arquivo(nome_arquivo, arquivo, &tamanho_arquivo) || tamanho_arquivo != elf.tamanho_nome ||\n"
         "        memcmp(arquivo, elf.nome, tamanho_arquivo) != 0)",
         "    if (0)"),
    )),
    Mutacao(("R7",), "V2", "bits reservados aceitos na autorização da política", (
        ("verifier/formatos.c",
         "            (arvore == arvore_anterior && atual <= componente_anterior) ||\n"
         "            (permissoes & ~(uint64_t)ADM_MASCARA_CONHECIDA) != 0)",
         "            (arvore == arvore_anterior && atual <= componente_anterior))"),
    )),
    Mutacao(("R7",), "V2", "lista de nomes da política fora de ordem aceita", (
        ("verifier/formatos.c",
         "        if (anterior != NULL && comparar_bytes(anterior, tam_anterior, nome, tam) >= 0)\n            return false;",
         "        if (0)\n            return false;"),
    )),
    Mutacao(("R3",), "V3", "validade máxima zero aceita na política", (
        ("verifier/formatos.c", "    if (saida->validade_maxima == 0)\n        return false;",
         "    if (0)\n        return false;"),
    )),
    Mutacao(("R3",), "V3", "validade do manifesto além da máxima aceita", (
        ("verifier/mrauth.c", "    if (expira_em - agora > validade_maxima)\n        return MERKLE_VALIDADE_EXCESSIVA;",
         "    if (0)\n        return MERKLE_VALIDADE_EXCESSIVA;"),
    )),
    Mutacao(("R6",), "V3", "validade da tabela inicial além da máxima aceita", (
        ("verifier/mrauth.c", "    if (revogacao.expira_em - agora > politica.validade_maxima)", "    if (0)"),
    )),
    Mutacao(("R6",), "V3", "validade da tabela nova além da máxima aceita", (
        ("verifier/mrauth.c", "    if (nova.expira_em - agora > politica.validade_maxima)", "    if (0)"),
    )),
    Mutacao(("R3",), "V3", "manifesto recusado no instante exato da expiração", (
        ("verifier/mrauth.c", "    if (agora > expira_em)\n        return MERKLE_MANIFESTO_EXPIRADO;",
         "    if (agora >= expira_em)\n        return MERKLE_MANIFESTO_EXPIRADO;"),
    )),
    Mutacao(("R3",), "V3", "tabela do estado recusada no instante exato da expiração", (
        ("verifier/mrauth.c", "    if (agora > estado->revogacao.expira_em)", "    if (agora >= estado->revogacao.expira_em)"),
    )),
    Mutacao(("R6",), "V3", "tabela nova recusada no instante exato da expiração", (
        ("verifier/mrauth.c", "    if (agora > nova.expira_em)", "    if (agora >= nova.expira_em)"),
    )),
    Mutacao(("R3", "R8"), "V3", "relógio não avança quando o comprovante é reaproveitado", (
        ("verifier/mrauth.c", "    bool atualizar_estado = !conferida || entrada->agora > estado.ultimo_tempo;",
         "    bool atualizar_estado = !conferida;"),
    )),
    Mutacao(("R3", "R8"), "V3", "relógio não avança no registrar com comprovante", (
        ("verifier/mrauth.c", "    bool atualizar_estado = !conferida || agora > estado.ultimo_tempo;",
         "    bool atualizar_estado = !conferida;"),
    )),
    Mutacao(("R3", "R8"), "V3", "relógio não avança na linha de base com a mesma versão", (
        ("verifier/mrauth.c", " || declaracao.versao > ler_u64(aceito + 4) || agora > estado.ultimo_tempo;",
         " || declaracao.versao > ler_u64(aceito + 4);"),
    )),
    Mutacao(("R4",), "V1", "registrar aceita árvore vazia ou profundidade errada", (
        ("verifier/mrauth.c",
         "    if (decisao.motivo == MERKLE_OK &&\n"
         "        (manifesto.numero_folhas == 0 || manifesto.raiz.niveis != profundidade(manifesto.numero_folhas)))",
         "    if (0)"),
    )),
)


class Resultado(NamedTuple):
    mutacao: Mutacao
    acusada: bool
    caso: str  # o primeiro caso que mudou de resultado, já resumido

    def problema(self) -> Optional[str]:
        esperado_sobreviver = self.mutacao.sobrevive_porque is not None
        if self.acusada == (not esperado_sobreviver):
            return None
        situacao = "acusada, mas devia sobreviver" if self.acusada else "sobreviveu"
        return f"{self.mutacao.descricao}: {situacao}"


def aplicar(raiz: Path, mutacao: Mutacao) -> None:
    for arquivo, antes, depois in mutacao.trocas:
        caminho = raiz / arquivo
        texto = caminho.read_text(encoding="utf-8")
        if texto.count(antes) != 1:
            raise SystemExit(f"{mutacao.descricao}: o trecho de {arquivo} não aparece uma vez só")
        caminho.write_text(texto.replace(antes, depois), encoding="utf-8")


_ASSERCAO = re.compile(r"^(?P<caso>.*?): esperado \[(?P<esperado>[^\]]*)\], veio (?P<veio>.*?) \(saída (?P<saida>-?\d+)\)")
_VETOR = re.compile(r"^(?P<caso>[^:]+): C=(?P<veio>\S+), Python=\S+, esperado=(?P<esperado>\S+)$")


def primeira_falha(saida: str) -> str:
    """Resume o primeiro caso que mudou de resultado na saída do ``make test``."""
    linhas = saida.splitlines()
    for linha in linhas:
        if "AssertionError: " not in linha:
            continue
        texto = linha.split("AssertionError: ", 1)[1]
        achado = _ASSERCAO.match(texto)
        if not achado:
            return texto[:120]
        esperado = re.findall(r"'(\w+)", achado["esperado"])
        veio = achado["veio"].split(" ")[0] or "nada"
        if achado["saida"].startswith("-"):
            veio += f" (saída {achado['saida']})"
        return f"`{achado['caso']}`: esperado {' ou '.join(esperado)}, veio {veio}"
    for linha in linhas:
        achado = _VETOR.match(linha.strip())
        if achado:
            return f"vetor `{achado['caso']}`: esperado {achado['esperado']}, veio {achado['veio']}"
    for linha in linhas:
        if "error:" in linha:
            return "não compilou"
    resto = [l for l in linhas if l.strip() and not l.startswith("make")]
    return resto[-1][:120] if resto else "falhou sem mensagem"


def rodar(mutacao: Optional[Mutacao], *, local: bool = False) -> Tuple[bool, str]:
    """(passou, saída) do ``make test`` numa cópia, com a mutação aplicada."""
    with tempfile.TemporaryDirectory() as pasta:
        raiz = Path(pasta)
        for nome in PASTAS:
            shutil.copytree(RAIZ_DO_REPOSITORIO / nome, raiz / nome,
                            ignore=shutil.ignore_patterns("build", "__pycache__"))
        if mutacao is not None:
            aplicar(raiz, mutacao)
        if local:
            build_dir = raiz / "build_mut"
            execucao = subprocess.run(
                ["make", "-s", "-C", str(raiz / "verifier"), f"BUILD_DIR={build_dir}",
                 f"PYTHON={sys.executable}", "test"],
                capture_output=True, text=True,
            )
        else:
            execucao = docker("run", "--rm", "-v", f"{raiz}:/repo:ro", IMAGEM, "sh", "-c", COMANDO_DOCKER)
        return execucao.returncode == 0, execucao.stdout + execucao.stderr


def medir(*, local: bool = False) -> List[Resultado]:
    if not local:
        if docker("info").returncode != 0:
            raise SystemExit("Precisa do Docker rodando (ou use --local).")
        construcao = docker("build", "-q", "-t", IMAGEM, str(APOIO))
        if construcao.returncode != 0:
            raise SystemExit(f"não consegui montar a imagem:\n{construcao.stderr}")
    passou, saida = rodar(None, local=local)
    if not passou:
        raise SystemExit(f"os testes já falham sem mutação nenhuma:\n{saida}")

    def uma(mutacao: Mutacao) -> Resultado:
        passou, saida = rodar(mutacao, local=local)
        return Resultado(mutacao, not passou, "" if passou else primeira_falha(saida))

    with ThreadPoolExecutor(max_workers=4) as execucoes:
        return list(execucoes.map(uma, MUTACOES))


def efeito(resultado: Resultado) -> str:
    """O que acontece sem a checagem: o ataque passa, outra regra recusa, ou nenhum teste percebe."""
    if not resultado.acusada:
        return "sobrevive, como esperado" if resultado.mutacao.sobrevive_porque else "**sobreviveu**"
    return "o ataque passa" if resultado.caso.endswith(", veio OK") else "outra regra recusa"


def relatorio(resultados: Sequence[Resultado]) -> str:
    acusadas = sum(r.acusada for r in resultados)
    passa = sum(efeito(r) == "o ataque passa" for r in resultados)
    linhas = [
        f"{acusadas} de {len(resultados)} mutações acusadas. Sem a checagem, o ataque passa em {passa} "
        f"e outra regra ainda recusa em {acusadas - passa}.",
        "",
        "| Regra | Violação | Checagem retirada | Sem a checagem | Primeiro caso que mudou |",
        "| --- | --- | --- | --- | --- |",
    ]
    for r in resultados:
        m = r.mutacao
        linhas.append(f"| {', '.join(m.regras)} | {m.violacao} | {m.descricao} | {efeito(r)} | {r.caso or '–'} |")

    esperadas = [r for r in resultados if not r.acusada and r.mutacao.sobrevive_porque]
    if esperadas:
        linhas += ["", "## Por que sobrevive", ""]
        linhas += [f"- **{r.mutacao.descricao}:** {r.mutacao.sobrevive_porque}." for r in esperadas]

    problemas = [p for p in (r.problema() for r in resultados) if p]
    if problemas:
        linhas += ["", "## Problemas", ""]
        linhas += [f"- {p}" for p in problemas]
    return "\n".join(linhas)


def main() -> int:
    local = "--local" in sys.argv[1:]
    resultados = medir(local=local)
    texto = relatorio(resultados)
    print(texto)
    if "--gravar" in sys.argv[1:]:
        ambiente = "no host (`--local`)" if local else "no Debian 13 (Docker)"
        cabecalho = (
            "# Mutações do verificador em C: resultado bruto\n\n"
            f"Gerado por `python3 -m tools.mutar_verificador{' --local' if local else ''} --gravar` ({ambiente}). "
            "Cada linha tira uma checagem do verificador numa cópia do repositório e roda "
            "`make -C verifier test`. A leitura está em `docs/argumento-de-seguranca.md`.\n\n"
            "A coluna \"Sem a checagem\" diz se o ataque do caso que mudou passa (o verificador aceita) "
            "ou se outra regra ainda o recusa, com o motivo que aparece na coluna da direita.\n\n"
        )
        SAIDA.write_text(cabecalho + texto + "\n", encoding="utf-8")
        print(f"\ngravado em {SAIDA.relative_to(RAIZ_DO_REPOSITORIO)}")
    problemas = [p for p in (r.problema() for r in resultados) if p]
    print("\ntudo certo" if not problemas else "\nHÁ PROBLEMAS")
    return 0 if not problemas else 1


if __name__ == "__main__":
    sys.exit(main())
