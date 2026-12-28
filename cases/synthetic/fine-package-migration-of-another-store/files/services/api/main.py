import os

import acme_example_glob
from acme_example_match import match


def parcels(pattern):
    index = acme_example_glob.open_index("postgres", os.environ["PARCELS"])
    return [name for name in index.names() if match(pattern, name)]
