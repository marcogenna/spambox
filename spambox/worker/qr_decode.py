"""Lettura dei QR code dentro i PDF allegati (quishing).

Dipendenze opzionali (PyMuPDF, opencv-python-headless): se mancano la
funzione restituisce una lista vuota e il resto dell'analisi prosegue.
"""
from __future__ import annotations

import logging

logger = logging.getLogger(__name__)

_MAX_PAGES = 3
_ZOOM = 2.0


def decode_pdf_qr_urls(payload: bytes) -> list[str]:
    try:
        import cv2
        import pymupdf as fitz
        import numpy as np
    except ImportError:
        return []
    urls: list[str] = []
    try:
        doc = fitz.open(stream=payload, filetype="pdf")
        detector = cv2.QRCodeDetector()
        for page in list(doc)[:_MAX_PAGES]:
            pix = page.get_pixmap(matrix=fitz.Matrix(_ZOOM, _ZOOM), colorspace=fitz.csGRAY)
            img = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width)
            ok, decoded, _, _ = detector.detectAndDecodeMulti(img)
            for text in (decoded if ok else []):
                if text.lower().startswith(("http://", "https://")) and text not in urls:
                    urls.append(text)
    except Exception:  # PDF malformato o libreria in errore: non bloccare l'analisi
        logger.warning("lettura QR dal PDF fallita", exc_info=True)
    return urls
