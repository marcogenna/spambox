"""PDF allegato usato solo come "portatore" di un link.

Corpo del messaggio vuoto e un PDF che contiene un collegamento esterno: il
link è nascosto dentro l'allegato per sfuggire ai controlli sul testo.
"""
from __future__ import annotations

from dataclasses import dataclass

from spambox.worker.mime_parser import Attachment


@dataclass
class PdfLinkMatch:
    filename: str
    url: str
    reason: str


def find_pdf_link_lure(
    attachments: list[Attachment], body_text: str, victim_urls: list[str] | None = None
) -> list[PdfLinkMatch]:
    # Link con l'email del destinatario che sta dentro un allegato: il corpo
    # può non essere vuoto (es. messaggio inoltrato), ma il caso è inequivocabile.
    for att in attachments:
        for vu in victim_urls or []:
            if vu in att.text_content:
                return [
                    PdfLinkMatch(
                        att.filename,
                        vu,
                        f"Il link personalizzato con l'email del destinatario è nascosto "
                        f"dentro l'allegato '{att.filename}', non nel testo del messaggio",
                    )
                ]
    if len(" ".join(body_text.split()).strip(" .")) > 40:
        return []
    for att in attachments:
        is_pdf = att.content_type == "application/pdf" or att.filename.lower().endswith(".pdf")
        if is_pdf and att.text_content.strip():
            url = att.text_content.splitlines()[0]
            return [
                PdfLinkMatch(
                    att.filename,
                    url,
                    f"Il messaggio non ha testo e allega un PDF ('{att.filename}') che contiene "
                    "solo un link esterno: tecnica per nascondere il link di phishing",
                )
            ]
    return []
