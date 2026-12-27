"""The suppliers whose price lists we import."""

SUPPLIERS = {
    "Fernhill Tools": "https://lists.fernhill.example",
    "Marlow & Finch": "https://files.marlowfinch.example",
    "Quayside Paints": "https://data.quayside.example",
}


def supplier_of(url):
    """The name of the supplier that an address belongs to, or None."""
    for name, address in SUPPLIERS.items():
        if url.startswith(address):
            return name
    return None


def supplier_url(url):
    """Returns the address of a price list when it belongs to a supplier we know."""
    url = url.strip()
    if supplier_of(url) is None:
        raise ValueError("This is not the address of a supplier")
    return url
