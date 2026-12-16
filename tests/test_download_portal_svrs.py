#!/usr/bin/env python

"""
Download do XML por chave no Portal de DF-e do SVRS (NFCom, NF3e, NFAg e NFGas).

Não acessa a rede: a sessão HTTP e o certificado são substituídos. Confere, por modelo, o
endereço do formulário, o campo "sistema", a página de origem e a leitura da resposta.
"""

import unittest
from unittest import mock

from pynfe.processamento.comunicacao import ComunicacaoSefaz
from pynfe.utils.webservices import DOWNLOAD_PORTAL_MODELOS, DOWNLOAD_PORTAL_SVRS

# chaves de exemplo: UF 35, AAMM 2612, CNPJ 11222333000181, modelo nas posições 21-22
CHAVES = {
    "nfcom": "35261211222333000181620010000000011000000010",
    "nf3e": "35261211222333000181660010000000011000000010",
    "nfag": "35261211222333000181750010000000011000000010",
    "nfgas": "35261211222333000181760010000000011000000010",
}


def _resposta(xml_js):
    r = mock.Mock()
    r.text = '<html><script>var stringJson = {"xml":"' + xml_js + '"};</script></html>'
    return r


class DownloadPortalSvrsTestCase(unittest.TestCase):
    def _comunicacao(self):
        return ComunicacaoSefaz("SP", "certificado.pfx", "senha", False)

    def _baixar(self, modelo, chave, resposta):
        sessao = mock.Mock()
        sessao.post.return_value = resposta
        cert = mock.Mock()
        cert.separar_arquivo.return_value = ("chave.pem", "cert.pem")
        with (
            mock.patch("pynfe.processamento.comunicacao.requests.Session", return_value=sessao),
            mock.patch("pynfe.processamento.comunicacao.CertificadoA1", return_value=cert),
        ):
            xml = self._comunicacao().download_nota(modelo=modelo, chave=chave)
        cert.excluir.assert_called_once()
        return xml, sessao.post.call_args

    def test_modelos_e_chaves_batem(self):
        self.assertEqual(set(DOWNLOAD_PORTAL_SVRS), set(DOWNLOAD_PORTAL_MODELOS.values()))
        for cod, modelo in DOWNLOAD_PORTAL_MODELOS.items():
            self.assertEqual(CHAVES[modelo][20:22], cod)

    def test_cada_modelo_usa_o_seu_formulario(self):
        esperado = {
            "nfcom": ("https://dfe-portal.svrs.rs.gov.br/NfcomSSL/DownloadXmlDfe", "Nfcom"),
            "nf3e": ("https://dfe-portal.svrs.rs.gov.br/NF3ESSL/DownloadXMLDFe", "Nf3e"),
            "nfag": ("https://dfe-portal.svrs.rs.gov.br/NFAGSSL/DownloadXMLDFe", "Nfag"),
            "nfgas": ("https://dfe-portal.svrs.rs.gov.br/NFGASSSL/DownloadXMLDFe", "Nfgas"),
        }
        for modelo, (url, sistema) in esperado.items():
            with self.subTest(modelo=modelo):
                xml, chamada = self._baixar(
                    modelo, CHAVES[modelo], _resposta("<doc>A &amp; B\\u003c/doc>")
                )
                self.assertEqual(chamada.args[0], url)
                campos = chamada.kwargs["files"]
                self.assertEqual(campos["sistema"], (None, sistema))
                self.assertEqual(campos["ChaveAcessoDfe"], (None, CHAVES[modelo]))
                self.assertEqual(campos["Ambiente"], (None, "1"))
                self.assertEqual(
                    chamada.kwargs["headers"]["Referer"], DOWNLOAD_PORTAL_SVRS[modelo]["referer"]
                )
                # escapes do JavaScript e entidades HTML são desfeitos
                self.assertEqual(xml, "<doc>A & B</doc>")

    def test_modelo_sem_download(self):
        with self.assertRaises(NotImplementedError):
            self._comunicacao().download_nota(modelo="nfe", chave=CHAVES["nfcom"])

    def test_chave_invalida(self):
        with self.assertRaises(ValueError):
            self._comunicacao().download_nota(modelo="nf3e", chave="123")

    def test_chave_de_outro_modelo_nao_vai_ao_portal(self):
        with (
            mock.patch("pynfe.processamento.comunicacao.requests.Session") as sessao,
            self.assertRaises(ValueError) as ctx,
        ):
            self._comunicacao().download_nota(modelo="nf3e", chave=CHAVES["nfcom"])
        self.assertIn("modelo 62", str(ctx.exception))
        sessao.assert_not_called()

    def test_ip_bloqueado(self):
        r = mock.Mock()
        r.text = '<div class="textoErro">IP não autorizado</div>'
        with self.assertRaises(PermissionError):
            self._baixar("nfag", CHAVES["nfag"], r)

    def test_xml_nao_devolvido(self):
        r = mock.Mock()
        r.text = "<html>Documento não localizado</html>"
        with self.assertRaises(ValueError):
            self._baixar("nfgas", CHAVES["nfgas"], r)


if __name__ == "__main__":
    unittest.main()
