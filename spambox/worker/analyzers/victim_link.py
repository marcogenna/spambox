"""Link che portano l'indirizzo del destinatario dopo il "#".

I kit di phishing aggiungono l'email della vittima al frammento dell'URL (in
chiaro o in base64) per precompilare la finta pagina di accesso: il frammento
non viene nemmeno inviato al server, quindi sfugge ai controlli sugli URL. Si
guarda solo il frammento: l'email nei parametri "?..." è comune nei link
legittimi di disiscrizione.
"""
from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from urllib.parse import unquote, urlparse

_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


@dataclass
class VictimLinkMatch:
    url: str
    reason: str


def _fragment_has_email(fragment: str) -> bool:
    if _EMAIL_RE.search(unquote(fragment)):
        return True
    try:
        padded = fragment + "=" * (-len(fragment) % 4)
        decoded = base64.b64decode(padded, validate=True).decode("ascii")
    except (binascii.Error, ValueError):
        return False
    return bool(_EMAIL_RE.fullmatch(decoded))


def find_victim_email_links(urls: list[str]) -> list[VictimLinkMatch]:
    for url in urls:
        try:
            parsed = urlparse(url)
        except ValueError:
            continue
        # Email nei parametri "?": comune nei link di disiscrizione, ma sospetta
        # se il link porta a una pagina .html/.php (tipica del finto login).
        query_hit = bool(
            parsed.query
            and parsed.path.lower().endswith((".htm", ".html", ".php", ".aspx"))
            and _EMAIL_RE.search(unquote(parsed.query))
        )
        if query_hit or (parsed.fragment and _fragment_has_email(parsed.fragment)):
            return [
                VictimLinkMatch(
                    url=url,
                    reason=(
                        f"Un link (verso '{parsed.netloc}') contiene l'indirizzo email del "
                        "destinatario: tecnica tipica delle finte pagine di accesso, che lo "
                        "usano per sembrare personalizzate"
                    ),
                )
            ]
    return []
