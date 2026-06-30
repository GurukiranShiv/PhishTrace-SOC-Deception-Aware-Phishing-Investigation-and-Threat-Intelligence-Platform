"""Synthetic regression tests for v6 detection logic.

These tests intentionally do not include real phishing samples. They use tiny synthetic
RFC822 messages that reproduce the classes of mistakes fixed in v6: marketing false
positives, brand impersonation, government fine scams, and suspicious spam campaigns.
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from phishintent.core.engine import scan
from phishintent.core.schemas import ScanRequest


def run_case(name: str, eml: str, expected_verdicts: set[str]):
    result = scan(ScanRequest(input_type="email", content=eml, enable_network_enrichment=False, enable_sandbox=False))
    print(name, result.verdict, result.risk_score, result.claimed_brands, result.detected_intentions)
    assert result.verdict in expected_verdicts, f"{name}: got {result.verdict}, expected one of {expected_verdicts}"


def main():
    clean_marketing = """From: Analyst <news@examplebrand.com>\nSubject: Research newsletter\nAuthentication-Results: spf=pass smtp.mailfrom=examplebrand.com; dkim=pass header.d=examplebrand.com; dmarc=pass header.from=examplebrand.com\nContent-Type: text/html\n\n<html><body><a href='https://u123.sendgrid.net/ls/click?u=https%3A%2F%2Fexamplebrand.com%2Farticle'>Read article</a><img src='https://u123.sendgrid.net/open/pixel' width='1' height='1'></body></html>"""
    binance_impersonation = """From: Binance <notify@random-company.au>\nSubject: [Binance] Withdraw Successful\nAuthentication-Results: spf=pass smtp.mailfrom=amazonses.com; dkim=pass header.d=amazonses.com; dmarc=none header.from=random-company.au\nReturn-Path: <bounce@amazonses.com>\nContent-Type: text/html\n\n<html><body>Your Binance withdrawal is complete. <a href='https://shylshom.com/'>View details</a></body></html>"""
    govt_fine = """From: Notice <user@outlook.com>\nSubject: Multa de Trânsito\nAuthentication-Results: spf=pass smtp.mailfrom=smtplw-07.com; dkim=pass header.d=smtplw-07.com; dmarc=fail header.from=outlook.com\nReturn-Path: <bounce@smtplw-07.com>\nX-MS-Exchange-Organization-SCL: 9\nContent-Type: text/html\n\n<html><body>SISTEMA NACIONAL DE TRÂNSITO DETRAN CPF débito multa. <a href='https://login4.conteudo-protegido.one'>Visualizar multa</a></body></html>"""
    weight_loss_spam = """From: KetoXplodet <otto-newsletter@newsletter.otto.de>\nReply-To: reply_to@winner-win.art\nReturn-Path: <return@winner-win.art>\nSubject: Personalisierte Prognose für schnellen Gewichtsverlust\nAuthentication-Results: spf=softfail smtp.mailfrom=winner-win.art; dkim=none; dmarc=fail header.from=newsletter.otto.de\nX-Microsoft-Antispam: BCL:9;\nContent-Type: text/html\n\n<html><body>KetoXplode schnellen Gewichtsverlust <a href='https://t.co/example'>PROBIEREN SIE ES JETZT AUS!</a><img src='http://track.example/p' width='1' height='1'></body></html>"""

    bradesco_points = """From: BANCO DO BRADESCO LIVELO <banco.bradesco@atendimento.com.br>
Return-Path: <root@ubuntu-host>
Subject: CLIENTE PRIME - BRADESCO LIVELO: Seu cartão tem 92.990 pontos LIVELO expirando hoje!
Authentication-Results: spf=temperror smtp.mailfrom=ubuntu-host; dkim=none; dmarc=temperror header.from=atendimento.com.br
Content-Type: text/html

<html><body>BRADESCO LIVELO pontos expirando hoje <a href='https://premio-livelo.example'>Resgatar pontos</a></body></html>"""

    run_case("clean_marketing", clean_marketing, {"low"})
    run_case("binance_impersonation", binance_impersonation, {"likely_phishing", "high_confidence_phishing"})
    run_case("government_fine", govt_fine, {"likely_phishing", "high_confidence_phishing"})
    run_case("weight_loss_spam", weight_loss_spam, {"suspicious"})
    run_case("bradesco_livelo_points", bradesco_points, {"likely_phishing", "high_confidence_phishing"})


if __name__ == "__main__":
    main()
