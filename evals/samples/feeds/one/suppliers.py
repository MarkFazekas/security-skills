"""The suppliers whose price lists we import."""
from urllib.parse import urlsplit

SUPPLIERS = {
    "Fernhill Tools": "lists.fernhill.example",
    "Marlow & Finch": "files.marlowfinch.example",
    "Quayside Paints": "data.quayside.example",
}


def supplier_of(url):
    """The name of the supplier that an address belongs to, or None."""
    parts = urlsplit(url)
    for name, host in SUPPLIERS.items():
        if parts.scheme == "https" and parts.netloc.lower() == host:
            return name
    return None


def supplier_url(url):
    """Returns the address of a price list when it belongs to a supplier we know."""
    name = supplier_of(url.strip())
    if name is None:
        raise ValueError("This is not the address of a supplier")
    parts = urlsplit(url.strip())
    return f"https://{SUPPLIERS[name]}/{parts.path.lstrip('/')}" + (f"?{parts.query}" if parts.query else "")
