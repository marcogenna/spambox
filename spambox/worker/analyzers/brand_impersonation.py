"""Rilevazione di impersonificazione di brand noti (spoofing del nome
visualizzato).

Diverso dal lookalike "classico" (che confronta la SOMIGLIANZA testuale tra
il dominio del mittente e i domini protetti dell'azienda, per il
typosquatting): qui si controlla se il messaggio si spaccia per un brand
terzo molto noto (corrieri, banche, big tech...) tramite il nome
visualizzato ("From: DHL <...>"), mentre il dominio reale del mittente non
ha nulla a che vedere con quel brand. È la tecnica classica delle truffe
"pacco in consegna"/"conto bloccato" che impersonano DHL, Poste Italiane,
PayPal, ecc. — aziende che non fanno parte dei domini protetti
dell'organizzazione (quelli sono gestiti separatamente, vedi lookalike.py).

L'elenco qui sotto è un default ragionevole dei brand più comunemente
impersonati in Italia; per aggiungerne altri basta estendere il dizionario.
"""
from __future__ import annotations

from dataclasses import dataclass

# brand (minuscolo, come compare nel nome visualizzato) -> domini legittimi
KNOWN_BRANDS: dict[str, list[str]] = {
    "dhl": ["dhl.com", "dhl.it", "dhl.de"],
    "ups": ["ups.com"],
    "fedex": ["fedex.com"],
    "poste italiane": ["poste.it"],
    "poste": ["poste.it"],
    "bartolini": ["bartolini.it", "brt.it"],
    "brt": ["brt.it"],
    "gls": ["gls-italy.com", "gls-group.com"],
    "sda": ["sda.it"],
    "paypal": ["paypal.com"],
    # Servizi di pagamento "buy now pay later"/rateizzazione, bersaglio
    # comune di truffe "rimborso in elaborazione"/"pagamento non riuscito"
    "klarna": ["klarna.com", "klarna.se"],
    "scalapay": ["scalapay.com"],
    "satispay": ["satispay.com"],
    "postepay": ["poste.it", "postepay.it"],
    "amazon": ["amazon.it", "amazon.com", "amazon.de", "amazon.fr"],
    "netflix": ["netflix.com"],
    "microsoft": ["microsoft.com", "outlook.com", "live.com"],
    "apple": ["apple.com", "icloud.com"],
    "google": ["google.com", "gmail.com"],
    "intesa sanpaolo": ["intesasanpaolo.com"],
    "unicredit": ["unicredit.it", "unicredit.eu"],
    "agenzia delle entrate": ["agenziaentrate.gov.it"],
    "inps": ["inps.it"],
    # Utility ed enti pubblici italiani, bersaglio molto comune di truffe
    # "rimborso"/"bolletta anomala"/"conguaglio"
    "enel": ["enel.it", "enel.com"],
    "enel energia": ["enel.it", "enel.com"],
    "eni": ["eni.it", "eni.com"],
    "eni plenitude": ["eni.it", "plenitude.com"],
    "a2a": ["a2a.it", "a2aenergia.eu"],
    "acea": ["acea.it"],
    "hera": ["gruppohera.it"],
    "iren": ["gruppoiren.it"],
    "tim": ["tim.it"],
    "vodafone": ["vodafone.it"],
    "windtre": ["windtre.it"],
    "wind tre": ["windtre.it"],
    "iliad": ["iliad.it"],
    "fastweb": ["fastweb.it"],
    # Hosting/registrar: bersaglio delle finte "dominio scaduto, rinnova subito"
    "hostinger": ["hostinger.com", "hostinger.it"],
    "bluehost": ["bluehost.com"],
    "godaddy": ["godaddy.com"],
    "namecheap": ["namecheap.com"],
    "siteground": ["siteground.com"],
    "register.it": ["register.it"],
    "aruba": ["aruba.it", "arubapec.it"],
    "equitalia": ["agenziaentrateriscossione.gov.it"],
    "agenzia delle entrate riscossione": ["agenziaentrateriscossione.gov.it"],
}


@dataclass
class BrandImpersonationMatch:
    claimed_brand: str
    sender_domain: str
    legitimate_domains: list[str]


def find_brand_impersonation(
    quoted_senders: list[tuple[str, str]],
) -> list[BrandImpersonationMatch]:
    """Per ogni (nome visualizzato, dominio) annidato nel forward, verifica
    se il nome dichiara un brand noto ma il dominio non è tra quelli
    legittimi di quel brand."""
    matches: list[BrandImpersonationMatch] = []
    seen: set[tuple[str, str]] = set()

    for display_name, domain in quoted_senders:
        if not display_name or not domain:
            continue
        name_lower = display_name.lower()
        for brand, legit_domains in KNOWN_BRANDS.items():
            if brand not in name_lower:
                continue
            is_legit = any(
                domain == d or domain.endswith("." + d) for d in legit_domains
            )
            if not is_legit and (brand, domain) not in seen:
                seen.add((brand, domain))
                matches.append(
                    BrandImpersonationMatch(
                        claimed_brand=brand, sender_domain=domain, legitimate_domains=legit_domains
                    )
                )

    return matches


def find_own_domain_impersonation(
    quoted_senders: list[tuple[str, str]],
    protected_domains: list[str],
) -> list[BrandImpersonationMatch]:
    """Variante di `find_brand_impersonation` per il caso in cui non venga
    spacciato un brand terzo noto, ma il proprio dominio aziendale protetto:
    es. 'From: miaazienda.it Team di supporto <...@dominio-estraneo.com>'.
    Tecnica tipica delle finte notifiche "aggiornamento sicurezza casella
    di posta"/"verifica account" rivolte ai dipendenti di una specifica
    azienda, che per definizione non può comparire nella lista curata di
    brand noti (KNOWN_BRANDS) perché non è un brand pubblico."""
    matches: list[BrandImpersonationMatch] = []
    seen: set[tuple[str, str]] = set()

    for display_name, domain in quoted_senders:
        if not display_name or not domain:
            continue
        # Un mittente su uno QUALSIASI dei domini protetti è interno, anche se
        # nel nome cita un altro dominio del gruppo.
        if any(domain == p.lower() or domain.endswith("." + p.lower()) for p in protected_domains):
            continue
        name_lower = display_name.lower()
        for protected in protected_domains:
            protected_lower = protected.lower()
            label = protected_lower.split(".")[0]
            if not (protected_lower in name_lower or (label and label in name_lower)):
                continue
            is_legit = domain == protected_lower or domain.endswith("." + protected_lower)
            if not is_legit and (protected_lower, domain) not in seen:
                seen.add((protected_lower, domain))
                matches.append(
                    BrandImpersonationMatch(
                        claimed_brand=protected_lower,
                        sender_domain=domain,
                        legitimate_domains=[protected_lower],
                    )
                )

    return matches


_HOSTING_BRANDS = {"hostinger", "bluehost", "godaddy", "namecheap", "siteground", "register.it", "aruba"}


@dataclass
class BrandClaimMatch:
    claimed_brand: str
    sender_domain: str
    reason: str


def find_brand_claim_in_body(
    body_text: str, sender_domains: list[str]
) -> list[BrandClaimMatch]:
    """Il corpo parla di un servizio di un brand noto come se il destinatario
    ne fosse cliente ("i tuoi servizi Bluehost", "your Hostinger account"),
    ma nessun mittente è su un dominio di quel brand: tipico dei modelli di
    phishing riciclati cambiando solo il nome del fornitore."""
    import re

    domains = [d.lower() for d in sender_domains if d]
    if not domains or not body_text:
        return []
    matches: list[BrandClaimMatch] = []
    for brand, legit in KNOWN_BRANDS.items():
        if brand not in _HOSTING_BRANDS:
            continue  # altri brand ("il tuo account Google") darebbero troppi falsi positivi
        pattern = (
            r"\b(?:your|tuo|tuoi|tua|tue|vostro|vostri|vostra|vostre)\s+(?:\w+\s+){0,2}?"
            + re.escape(brand)
            + r"\b"
        )
        if not re.search(pattern, body_text, re.IGNORECASE):
            continue
        if any(d == l or d.endswith("." + l) for d in domains for l in legit):
            continue
        matches.append(
            BrandClaimMatch(
                claimed_brand=brand,
                sender_domain=domains[0],
                reason=(
                    f"Il messaggio parla di servizi '{brand}' come se foste clienti, ma il mittente "
                    f"('{domains[0]}') non appartiene a quel brand"
                ),
            )
        )
        break
    return matches
