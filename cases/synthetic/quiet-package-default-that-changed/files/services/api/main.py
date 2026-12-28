import acme_example_glob
from acme_example_match import match


def parcels(pattern, names):
    return [name for name in acme_example_glob.glob(names) if match(pattern, name)]
