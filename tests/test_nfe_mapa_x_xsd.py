"""Todo caminho do mapa de estrutura da NF-e tem de existir no XSD embarcado.

O wsnf monta o XML pelo mapa (`schemaNFe_v1.00.json`) e valida contra estes XSDs antes
de transmitir. Um caminho que não existe no leiaute só aparece quando um cliente manda o
campo, e aí a nota é barrada no gate de schema. Foi o que aconteceu com
`dataPrevistaEntrega` (apontava para `dhPrevEntrega`, que o leiaute nunca teve) e o que
aconteceria com `vProdLiqTot` se ele fosse posto dentro do `ICMSTot`: no leiaute ele é
filho direto de `total` (NT 2026.008).
"""
import json
from pathlib import Path

import pytest
from lxml import etree

XS = "{http://www.w3.org/2001/XMLSchema}"
RAIZ = Path(__file__).resolve().parents[1] / "pynfe" / "data"
MAPA = RAIZ / "SCHEMAs" / "NF-e" / "schemaNFe_v1.00.json"
XSDS = [RAIZ / "XSDs" / "NF-e" / f for f in ("leiauteNFe_v4.00.xsd", "DFeTiposBasicos_v1.00.xsd")]

# Caminhos que o PL_010i não tem mais, de propósito fora desta lista de pendências só
# quando forem refeitos no leiaute novo. Ficam no mapa para que um cliente que mande os
# campos receba o erro do gate de schema, em vez de o campo sumir em silêncio.
# - pISEspec: saiu do grupo IS na NT 2025.002 v1.50 (o IS só começa em 2027).
# A monofásica, que também estava aqui, foi refeita no leiaute novo (BBP-2177).
# Nenhuma emissão de nenhum hub usou esses campos (medido em 15/12/2026, BBP-2177).
QUEBRADOS_CONHECIDOS = {
    "itens[]/tributos/is/aliquotaEspecifica",
}


@pytest.fixture(scope="module")
def mapa() -> dict:
    return json.loads(MAPA.read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def resolver():
    docs = [etree.parse(str(p)).getroot() for p in XSDS]
    tipos = {
        el.get("name"): el
        for d in docs
        for el in d
        if el.tag in (XS + "complexType", XS + "simpleType")
    }
    tnfe = next(el for el in docs[0] if el.tag == XS + "complexType" and el.get("name") == "TNFe")
    agrupadores = {
        XS + n for n in ("sequence", "choice", "all", "complexContent", "extension", "simpleContent")
    }

    def filhos(node) -> dict:
        out = {}

        def visita(n):
            for c in n:
                if c.tag == XS + "element":
                    out[c.get("name")] = c
                elif c.tag == XS + "attribute":
                    out["@" + c.get("name")] = c
                elif c.tag in agrupadores:
                    visita(c)

        ct = node.find(XS + "complexType")
        if ct is None:
            ct = tipos.get(node.get("type"))
        if ct is not None:
            visita(ct)
            ext = ct.find(f"{XS}complexContent/{XS}extension")
            if ext is not None and ext.get("base") in tipos:
                visita(tipos[ext.get("base")])
        return out

    def primeiro_ausente(caminho: str):
        node = etree.Element(XS + "element")
        node.append(tnfe)
        for parte in caminho.split("/")[1:]:  # sem o "NFe"
            nome = parte.split("[")[0]
            achados = filhos(node)
            if nome not in achados:
                return nome
            node = achados[nome]
        return None

    return primeiro_ausente


def _caminhos(no, chave=""):
    if isinstance(no, dict):
        for k, v in no.items():
            yield from _caminhos(v, f"{chave}/{k}" if chave else k)
    elif isinstance(no, list):
        for v in no:
            yield from _caminhos(v, chave + "[]")
    elif isinstance(no, str) and no.startswith("NFe/"):
        yield chave, no


def test_todo_caminho_do_mapa_existe_no_xsd(mapa, resolver):
    quebrados = {chave for chave, caminho in _caminhos(mapa) if resolver(caminho)}
    novos = quebrados - QUEBRADOS_CONHECIDOS
    assert not novos, f"caminhos do mapa que não existem no XSD: {sorted(novos)}"
    resolvidos = QUEBRADOS_CONHECIDOS - quebrados
    assert not resolvidos, f"já existem no XSD, tire da lista de pendências: {sorted(resolvidos)}"


@pytest.mark.parametrize(
    "chave,caminho",
    [
        ("itens[]/valorUnitarioLiquido", "NFe/infNFe/det/prod/vUnComLiq"),
        ("itens[]/valorLiquido", "NFe/infNFe/det/prod/vProdLiq"),
        ("total/valorProdutosServicosLiquido", "NFe/infNFe/total/vProdLiqTot"),
        (
            "itens[]/tributos/icms/valorPrevisto_ICMSPrevistoPagtoAntecip",
            "NFe/infNFe/det/imposto/ICMS/ICMSPrevistoPagtoAntecip/vICMSPrevisto",
        ),
        ("dataPrevistaEntrega", "NFe/infNFe/ide/dPrevEntrega"),
    ],
)
def test_campos_da_nt_2026_008_no_mapa(mapa, resolver, chave, caminho):
    assert dict(_caminhos(mapa)).get(chave) == caminho
    assert resolver(caminho) is None


def test_vprodliqtot_e_filho_de_total_antes_do_icmstot():
    """No leiaute o total começa por vProdLiqTot (0-1) e só depois vem o ICMSTot."""
    leiaute = etree.parse(str(XSDS[0])).getroot()
    total = next(el for el in leiaute.iter(XS + "element") if el.get("name") == "total")
    seq = total.find(f"{XS}complexType/{XS}sequence")
    nomes = [c.get("name") for c in seq if c.tag == XS + "element"]
    assert nomes[:2] == ["vProdLiqTot", "ICMSTot"]


IB = "NFe/infNFe/det/imposto/IBSCBS"


@pytest.mark.parametrize(
    "chave,caminho",
    [
        (
            "emitente/identificacaoAdicional/cpf",
            "NFe/infNFe/emit/gIdentificacaoAdicional/CPFAdicional",
        ),
        (
            "emitente/identificacaoAdicional/cnpj",
            "NFe/infNFe/emit/gIdentificacaoAdicional/CNPJAdicional",
        ),
        ("emitente/contranotaProdutorRural", "NFe/infNFe/emit/gContranotaPR/cIndOpCN"),
        ("destinatario/codigoObra", "NFe/infNFe/dest/cCIBObra"),
        (
            "destinatario/identificacaoAdicional/cnpj",
            "NFe/infNFe/dest/gIdentificacaoAdicional/CNPJAdicional",
        ),
        ("itens[]/numeroDpi", "NFe/infNFe/det/prod/nDPI"),
        ("itens[]/identificacaoProduto/tipo", "NFe/infNFe/det/prod/identProd/tpIdentProd"),
        ("itens[]/identificacaoProduto/codigo", "NFe/infNFe/det/prod/identProd/cIdentProd"),
        ("itens[]/identificacaoProduto/automotor", "NFe/infNFe/det/prod/identProd/indAutomotor"),
        ("itens[]/tributos/ibscbs/reducaoBaseCalculo/valorIbs", f"{IB}/gIBSCBS/gRedBC/vRedBCIBS"),
        ("itens[]/tributos/ibscbs/reducaoBaseCalculo/valorCbs", f"{IB}/gIBSCBS/gRedBC/vRedBCCBS"),
        ("itens[]/tributos/ibscbs/cbs/indicadorTransicao408", f"{IB}/gIBSCBS/gCBS/indTransicao408"),
        ("itens[]/tributos/ibscbs/transferenciaCredito/competencia", f"{IB}/gTransfCred/competApur"),
        ("itens[]/tributos/ibscbs/estornoCredito/dataPerda", f"{IB}/gEstornoCred/dPerda"),
        (
            "itens[]/tributos/ibscbs/creditoPresumidoOperacao/declaracaoPagamento",
            f"{IB}/gCredPresOper/xDecPag",
        ),
        ("itens[]/dfeReferenciado[]/chaveAcesso", "NFe/infNFe/det/DFeReferenciado[]/chaveAcesso"),
        ("itens[]/dfeReferenciado[]/numero", "NFe/infNFe/det/DFeReferenciado[]/nItem"),
        (
            "itens[]/dfeReferenciado[]/indicadorReferenciaPerda",
            "NFe/infNFe/det/DFeReferenciado[]/indRefPerda",
        ),
        ("itens[]/pagamentoAntecipado[]/chave", "NFe/infNFe/det/gPagAntecipado/gRefNFe[]/refNFe"),
    ],
)
def test_campos_da_nt_2025_002_v160_no_mapa(mapa, resolver, chave, caminho):
    """Grupos e campos que o schema da 1ª etapa (14/12/2026) criou."""
    assert dict(_caminhos(mapa)).get(chave) == caminho
    assert resolver(caminho) is None


MONO = f"{IB}/gIBSCBSMono"


@pytest.mark.parametrize(
    "chave,caminho",
    [
        ("codigoIndicadorOperacao", "NFe/infNFe/ide/cIndOp"),
        ("compraGovernamental/documentosAnteriores[]/chave", "NFe/infNFe/ide/gCompraGov/refDFeAnt[]"),
        ("emitente/regimeIbsCbs", "NFe/infNFe/emit/tpRegimeIBSCBS"),
        ("emitente/inscricaoSuframa", "NFe/infNFe/emit/ISUFEmit"),
        ("itens[]/codigoAtividadeSimples", "NFe/infNFe/det/prod/cAtivSN"),
        ("itens[]/tributos/ibscbs/uf/devolucao/percentual", f"{IB}/gIBSCBS/gIBSUF/gDevTrib/pDevTrib"),
        ("itens[]/tributos/ibscbs/cbs/devolucao/percentual", f"{IB}/gIBSCBS/gCBS/gDevTrib/pDevTrib"),
        ("itens[]/tributos/ibscbs/cbs/areaIncentivada/tipo", f"{IB}/gIBSCBS/gCBS/gALCZFMCBS/tpALCZFMCBS"),
        ("itens[]/tributos/ibscbs/simplesNacional/ibs/valor", f"{IB}/gTribSN/gIBSSN/vIBSSN"),
        ("itens[]/tributos/ibscbs/simplesNacional/cbs/aliquota", f"{IB}/gTribSN/gCBSSN/pCBSSN"),
        ("itens[]/tributos/ibscbs/monofasico/ibsAdRem/padrao/aliquota", f"{MONO}/gIBSMonoAdRem/gMonoPadrao/adRemIBS"),
        ("itens[]/tributos/ibscbs/monofasico/ibsAdValorem/padrao/valorUF", f"{MONO}/gIBSMonoAdValorem/gMonoPadrao/vIBSMonoUF"),
        ("itens[]/tributos/ibscbs/monofasico/cbsAdRem/retido/valor", f"{MONO}/gCBSMonoAdRem/gMonoRet/vCBSMonoRet"),
        ("itens[]/tributos/ibscbs/monofasico/cbsAdValorem/diferencaBiocombustivel/valor", f"{MONO}/gCBSMonoAdValorem/gpBioDiferenca/vCBSDiferenca"),
        ("itens[]/tributos/ibscbs/monofasico/valorTotalIbs", f"{MONO}/vTotIBSMonoItem"),
        ("total/valorIbsSimplesNacional", "NFe/infNFe/total/IBSCBSTot/gTribSN/vIBSSN"),
        ("total/valorCbsMonoRetencao", "NFe/infNFe/total/IBSCBSTot/gMono/vCBSMonoReten"),
        ("vinculacaoPagamento[]/numeroPagamento", "NFe/infNFe/gPgtoVinc/gPgto[]/@nPag"),
        ("vinculacaoPagamento[]/idTransacao", "NFe/infNFe/gPgtoVinc/gPgto[]/@idTransacao"),
        ("vinculacaoPagamento[]/cnpjBaseInstituicao", "NFe/infNFe/gPgtoVinc/gPgto[]/CNPJBasePSP"),
    ],
)
def test_campos_do_simples_pagamento_v140_e_monofasica_no_mapa(mapa, resolver, chave, caminho):
    """NT 2026.005 (Simples), NT 2026.006 (gPgtoVinc), NT 2025.002 v1.40 e o leiaute novo
    da monofásica (v1.50)."""
    assert dict(_caminhos(mapa)).get(chave) == caminho
    assert resolver(caminho) is None
